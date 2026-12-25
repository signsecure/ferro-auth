use super::*;
use crate::field_validator::*;
use crate::verification_token_storage::TokenStorage;
use better_auth_core::{
    context::*,
    db::{from_record, to_record},
    error::{ApiError, BetterAuthError},
    record,
    types::*,
};
use better_auth_utils::generate_id;
use chrono::{DateTime, Duration, Utc};
use http::StatusCode;
use serde::{Deserialize, Serialize};
use std::{
    collections::{HashMap, HashSet},
    sync::{Weak, atomic::AtomicI64},
};
use tokio::sync::Mutex as Gate;

#[derive(Clone)]
pub struct InternalAdapterImpl {
    pub(crate) adapter: Arc<dyn DbAdapter>,
    pub(crate) options: Arc<BetterAuthOptions>,
    pub(crate) cache: Option<Arc<dyn SecondaryStorage>>,
    hooks: Vec<DatabaseHooks>,
    output: Arc<Result<OutputFields>>,
    pub(crate) tokens: TokenStorage,
    pub(crate) cleanup: Arc<AtomicI64>,
    pub(crate) workerd: bool,
    locks: Arc<Mutex<HashMap<String, Weak<Gate<u64>>>>>,
}

#[derive(Clone, Copy)]
pub(crate) enum ActionKind {
    Create,
    Update,
    Delete,
}
use ActionKind::*;

pub(crate) fn stamped(mut data: DbRecord) -> DbRecord {
    let now = Utc::now();
    for k in ["createdAt", "updatedAt"] {
        data.entry(k.into()).or_insert_with(|| now.into());
    }
    data
}
fn normalized(mut data: DbRecord) -> DbRecord {
    if let Some(DbValue::String(s)) = data.get_mut("email") {
        *s = s.to_lowercase()
    }
    data
}
fn credential(id: &str) -> Vec<Where> {
    vec![
        Where::eq("userId", id),
        Where::eq("providerId", "credential"),
        Where::eq("accountId", id),
    ]
}
fn cancelled() -> Error {
    ApiError::with_message(
        StatusCode::BAD_REQUEST,
        "Operation cancelled by database hook",
    )
    .into()
}
pub(crate) fn ttl(at: DateTime<Utc>) -> u64 {
    (at - Utc::now()).num_seconds().max(0) as u64
}

#[derive(Serialize, Deserialize, Clone)]
#[serde(rename_all = "camelCase")]
struct Reference {
    token: String,
    expires_at: i64,
}
#[derive(Serialize, Deserialize)]
struct Cached {
    session: Session,
    user: Option<User>,
}
enum Revocation<'a> {
    User(&'a str, Vec<Reference>),
    Tokens(&'a [String]),
}
impl InternalAdapterImpl {
    pub fn new(adapter: Arc<dyn DbAdapter>, options: impl Into<Arc<BetterAuthOptions>>) -> Self {
        let options = options.into();
        Self {
            adapter,
            cache: options
                .secondary_storage
                .clone()
                .map(wrap_secondary_storage),
            output: Arc::new(OutputFields::new(&options)),
            hooks: vec![options.database_hooks.clone()],
            options,
            tokens: Default::default(),
            cleanup: Default::default(),
            workerd: better_auth_core::env::is_workerd(),
            locks: Default::default(),
        }
    }
    pub fn with_hooks(mut self, hooks: Vec<DatabaseHooks>) -> Self {
        self.hooks = hooks;
        self
    }
    pub fn with_runtime_probe(mut self, probe: &better_auth_core::env::RuntimeProbe<'_>) -> Self {
        self.workerd = probe.is_workerd();
        self
    }
    pub fn with_token_storage(mut self, tokens: TokenStorage) -> Self {
        self.tokens = tokens;
        self
    }
    pub(crate) fn db(&self) -> Arc<dyn DbAdapter> {
        current_adapter(&self.adapter)
    }
    fn output(&self) -> Result<&OutputFields> {
        self.output.as_ref().as_ref().map_err(Clone::clone)
    }
    /// The lock of a key. Those of users count the revocations of their
    /// sessions, see [`Self::is_live`].
    pub(crate) fn lock(&self, key: &str) -> Arc<Gate<u64>> {
        let mut locks = self.locks.lock().unwrap();
        locks.retain(|_, v| v.strong_count() > 0);
        if let Some(gate) = locks.get(key).and_then(Weak::upgrade) {
            return gate;
        }
        let gate = Arc::new(Gate::new(0));
        locks.insert(key.into(), Arc::downgrade(&gate));
        gate
    }
    fn operations(&self, m: &str, a: ActionKind) -> impl Iterator<Item = &OperationHooks> {
        self.hooks.iter().map(move |h| {
            let model = match m {
                "user" => &h.user,
                "account" => &h.account,
                "session" => &h.session,
                _ => &h.verification,
            };
            match a {
                Create => &model.create,
                Delete => &model.delete,
                Update => &model.update,
            }
        })
    }
    pub(crate) async fn before(
        &self,
        m: &str,
        a: ActionKind,
        mut data: DbRecord,
    ) -> Result<Option<DbRecord>> {
        let mut patches = DbRecord::new();
        for callback in self.operations(m, a).filter_map(|op| op.before.as_ref()) {
            match callback(HookData {
                data: data.clone(),
                context: try_current_endpoint_context(),
            })
            .await?
            {
                HookDecision::Cancel => return Ok(None),
                HookDecision::Replace(patch) if matches!(a, Update) => patches.extend(patch),
                HookDecision::Replace(patch) if matches!(a, Create) => data.extend(patch),
                _ => {}
            }
        }
        data.extend(patches);
        Ok(Some(data))
    }
    pub(crate) async fn after(&self, m: &str, a: ActionKind, data: &DbRecord) -> Result<()> {
        for callback in self.operations(m, a).filter_map(|op| op.after.clone()) {
            let input = HookData {
                context: try_current_endpoint_context(),
                data: data.clone(),
            };
            queue_after_transaction_hook(move || callback(input)).await?;
        }
        Ok(())
    }
    pub(crate) async fn insert(&self, m: &str, data: DbRecord) -> Result<DbRecord> {
        let mut args = CreateArgs::new(m, data);
        args.force_allow_id = true;
        self.db().create(args).await
    }
    pub(crate) fn generate(&self, m: &str) -> String {
        match &self.options.advanced.database.generate_id {
            Some(GenerateId::Uuid) => uuid::Uuid::new_v4().to_string(),
            Some(GenerateId::Custom(f)) => f(GenerateIdParams {
                model: m,
                size: None,
            })
            .unwrap_or_else(|| generate_id(None)),
            _ => generate_id(None),
        }
    }
    async fn create<T: serde::de::DeserializeOwned>(&self, m: &str, data: DbRecord) -> Result<T> {
        let data = self
            .before(m, Create, stamped(data))
            .await?
            .ok_or_else(cancelled)?;
        let row = self.insert(m, data).await?;
        self.after(m, Create, &row).await?;
        from_record(row)
    }
    pub(crate) async fn deleting(&self, m: &str, ws: Vec<Where>) -> Result<Option<Vec<DbRecord>>> {
        let mut args = FindManyArgs::new(m, ws);
        args.limit = Some(i64::MAX as u64);
        let rows = self.db().find_many(args).await?;
        for r in &rows {
            if self.before(m, Delete, r.clone()).await?.is_none() {
                return Ok(None);
            }
        }
        Ok(Some(rows))
    }
    pub(crate) async fn remove(&self, m: &str, ws: Vec<Where>) -> Result<()> {
        let Some(rows) = self.deleting(m, ws.clone()).await? else {
            return Ok(());
        };
        if rows.is_empty() {
            return Ok(());
        }
        self.db().delete_many(WhereArgs::new(m, ws)).await?;
        for r in rows {
            self.after(m, Delete, &r).await?
        }
        Ok(())
    }
    async fn update_user_where(&self, w: Where, data: DbRecord) -> Result<User> {
        let data = self
            .before("user", Update, normalized(data))
            .await?
            .ok_or_else(cancelled)?;
        let row = self.db().update(UpdateArgs::new("user", [w], data)).await?;
        let user = require_updated_user(row.clone().map(from_record).transpose()?)?;
        self.after("user", Update, &row.unwrap()).await?;
        let db = self.clone();
        let copy = user.clone();
        queue_after_transaction_hook_with_handler(
            move || async move { db.refresh_user_sessions(&copy).await },
            |e| async move {
                tracing::error!("Failed to refresh committed user sessions: {e}");
                Ok(())
            },
        )
        .await?;
        Ok(user)
    }
    fn sessions_db(&self) -> bool {
        self.cache.is_none() || self.options.session.store_session_in_database == Some(true)
    }
    fn preserve(&self) -> bool {
        self.cache.is_some() && self.options.session.preserve_session_in_database == Some(true)
    }
    fn lifetime(&self) -> i64 {
        self.options
            .session
            .expires_in
            .filter(|&s| s != 0)
            .unwrap_or(604800)
    }
    fn cutoff_lifetime(&self) -> u64 {
        let impersonation = self
            .options
            .plugins
            .iter()
            .find(|p| p.id() == "admin")
            .and_then(|p| p.options())
            .and_then(|o| o.get("impersonationSessionDuration")?.as_u64())
            .unwrap_or(0);
        impersonation.max(self.lifetime().max(86400) as u64)
    }
    async fn refs(&self, id: &str) -> Result<Vec<Reference>> {
        let Some(cache) = &self.cache else {
            return Ok(vec![]);
        };
        let raw = cache.get(&format!("active-sessions-{id}")).await?;
        Ok(raw
            .and_then(|s| serde_json::from_str(&s).ok())
            .unwrap_or_default())
    }
    async fn set_refs(&self, id: &str, mut refs: Vec<Reference>) -> Result<()> {
        let Some(cache) = &self.cache else {
            return Ok(());
        };
        let now = Utc::now().timestamp_millis();
        let mut seen = HashSet::new();
        refs.retain(|r| r.expires_at > now && seen.insert(r.token.clone()));
        refs.sort_by_key(|r| r.expires_at);
        let ttl = refs.last().map_or(0, |r| (r.expires_at - now) / 1000);
        let key = format!("active-sessions-{id}");
        if ttl > 0 {
            cache
                .set(&key, &serde_json::to_string(&refs)?, Some(ttl as u64))
                .await
        } else {
            cache.delete(&key).await
        }
    }
    /// Whether the row of a session was neither deleted nor ended.
    async fn is_live(&self, token: &str) -> Result<bool> {
        let mut conditions = vec![Where::eq("token", token)];
        if self.preserve() {
            conditions.push(Where::new("expiresAt", Operator::Gt, Utc::now()));
        }
        let args = FindOneArgs::new("session", conditions);
        Ok(self.db().find_one(args).await?.is_some())
    }
    /// Copies a session to the secondary storage. Returns whether the session
    /// still exists: one that was revoked while it was being updated is not
    /// written.
    async fn mirror(&self, session: Session, updating: bool) -> Result<bool> {
        let Some(cache) = &self.cache else {
            return Ok(true);
        };
        let id = &session.user_id;
        let user = self.find_user_by_id(id).await?;
        let gate = self.lock(&format!("sessions:{id}"));
        // An expired session is removed below, whether or not it was revoked.
        let checks_row = updating && self.sessions_db() && ttl(session.expires_at) > 0;
        // A revocation deletes the row first, and then evicts the token and
        // counts up under the lock. So if the row was there and the count is
        // unchanged, the revocation is yet to evict what is written here. The
        // lock is not held during the query, since a transaction that holds
        // the only connection may be waiting for the lock.
        let guard = loop {
            let revocations = *gate.lock().await;
            if checks_row && !self.is_live(&session.token).await? {
                return Ok(false);
            }
            let guard = gate.lock().await;
            if !checks_row || *guard == revocations {
                break guard;
            }
        };
        if updating
            && (!self.sessions_db() || self.preserve())
            && cache.get(&session.token).await?.is_none()
        {
            return Ok(true);
        }
        let mut refs = self.refs(id).await?;
        refs.retain(|r| r.token != session.token);
        refs.push(Reference {
            token: session.token.clone(),
            expires_at: session.expires_at.timestamp_millis(),
        });
        self.set_refs(id, refs).await?;
        let seconds = ttl(session.expires_at);
        if seconds > 0 {
            cache
                .set(
                    &session.token,
                    &serde_json::to_string(&Cached {
                        session: session.clone(),
                        user,
                    })?,
                    Some(seconds),
                )
                .await?;
        } else {
            cache.delete(&session.token).await?;
        }
        drop(guard);
        // Another process does not share the lock. It may have evicted the
        // token right before it was written.
        if checks_row && !self.is_live(&session.token).await? {
            self.evict_from(id, &[&session.token]).await?;
            return Ok(false);
        }
        Ok(true)
    }
    /// Removes tokens of a user from the secondary storage.
    async fn evict_from(&self, id: &str, tokens: &[&str]) -> Result<()> {
        let Some(cache) = &self.cache else {
            return Ok(());
        };
        let gate = self.lock(&format!("sessions:{id}"));
        let mut revocations = gate.lock().await;
        *revocations += 1;
        for token in tokens {
            cache.delete(token).await?;
        }
        let mut refs = self.refs(id).await?;
        refs.retain(|r| !tokens.contains(&r.token.as_str()));
        self.set_refs(id, refs).await
    }
    async fn evict(&self, id: String, mut refs: Vec<Reference>) -> Result<()> {
        let Some(cache) = self.cache.clone() else {
            return Ok(());
        };
        refs.extend(self.refs(&id).await?);
        let cutoff = Utc::now().timestamp_millis();
        let db = self.clone();
        queue_after_transaction_hook_with_handler(
            move || async move {
                let gate = db.lock(&format!("sessions:{id}"));
                let mut revocations = gate.lock().await;
                *revocations += 1;
                let key = format!("revoked-sessions-before-{id}");
                let previous = cache
                    .get(&key)
                    .await?
                    .and_then(|s| s.parse().ok())
                    .unwrap_or(0);
                cache
                    .set(
                        &key,
                        &previous.max(cutoff).to_string(),
                        Some(db.cutoff_lifetime()),
                    )
                    .await?;
                let tokens: HashSet<_> = refs.into_iter().map(|r| r.token).collect();
                for token in &tokens {
                    cache.delete(token).await?
                }
                let mut remaining = db.refs(&id).await?;
                remaining.retain(|r| !tokens.contains(&r.token));
                db.set_refs(&id, remaining).await
            },
            |e| async move { Err(e) },
        )
        .await
    }
    async fn evict_tokens(&self, tokens: &[String]) -> Result<()> {
        let Some(cache) = self.cache.clone() else {
            return Ok(());
        };
        let db = self.clone();
        let tokens = tokens.to_owned();
        let evict = move || async move {
            for token in tokens {
                if let Some(c) = cache
                    .get(&token)
                    .await?
                    .and_then(|s| serde_json::from_str::<Cached>(&s).ok())
                {
                    db.evict_from(&c.session.user_id, &[&token]).await?;
                } else {
                    cache.delete(&token).await?;
                }
            }
            Ok(())
        };
        if self.sessions_db() {
            queue_after_transaction_hook_with_handler(evict, |e| async move { Err(e) }).await
        } else {
            evict().await
        }
    }
    /// Evicts the tokens of rows that were just deleted. A refresh may have
    /// written them again since [`Self::evict_tokens`] ran.
    async fn evict_rows(&self, rows: &[DbRecord]) -> Result<()> {
        if self.cache.is_none() {
            return Ok(());
        }
        let mut tokens: HashMap<String, Vec<String>> = HashMap::new();
        for row in rows {
            let text = |name: &str| row.get(name).and_then(DbValue::as_str);
            if let (Some(id), Some(token)) = (text("userId"), text("token")) {
                tokens.entry(id.into()).or_default().push(token.into());
            }
        }
        let db = self.clone();
        queue_after_transaction_hook_with_handler(
            move || async move {
                for (id, tokens) in tokens {
                    let tokens: Vec<_> = tokens.iter().map(String::as_str).collect();
                    db.evict_from(&id, &tokens).await?;
                }
                Ok(())
            },
            |e| async move { Err(e) },
        )
        .await
    }
    async fn end_sessions(&self, scope: Revocation<'_>, deleting_user: bool) -> Result<()> {
        // Token eviction is independent of a veto on the database row.
        if let Revocation::Tokens(tokens) = &scope {
            self.evict_tokens(tokens).await?;
        }
        let mut ws = match &scope {
            Revocation::User(id, _) => vec![Where::eq("userId", *id)],
            Revocation::Tokens(tokens) => vec![Where::new(
                "token",
                Operator::In,
                DbValue::Array(tokens.iter().map(|s| s.clone().into()).collect()),
            )],
        };
        let preserve = self.preserve() && !deleting_user;
        let now = Utc::now();
        if preserve {
            ws.push(Where::new("expiresAt", Operator::Gt, now))
        }
        let mut deleted = vec![];
        if self.sessions_db() {
            if let Some(rows) = self.deleting("session", ws.clone()).await? {
                if preserve {
                    self.db()
                        .update_many(UpdateArgs::new("session", ws, record! {"expiresAt"=>now}))
                        .await?;
                } else {
                    self.db().delete_many(WhereArgs::new("session", ws)).await?;
                }
                deleted = rows;
            } else if !deleting_user {
                return Ok(());
            }
        }
        match scope {
            Revocation::User(id, refs) => self.evict(id.into(), refs).await?,
            Revocation::Tokens(_) => self.evict_rows(&deleted).await?,
        }
        for r in deleted {
            self.after("session", Delete, &r).await?
        }
        Ok(())
    }
}

#[async_trait]
impl InternalAdapter for InternalAdapterImpl {
    async fn create_oauth_user(
        &self,
        user: DbRecord,
        account: DbRecord,
    ) -> Result<UserWithAccount> {
        run_with_transaction(&self.adapter, || async {
            let user: User = self.create("user", normalized(user.clone())).await?;
            let mut data = account.clone();
            data.insert("userId".into(), user.id.clone().into());
            let account = self.create_account(data).await?;
            Ok(UserWithAccount { user, account })
        })
        .await
    }
    async fn create_user(&self, user: DbRecord, source: UserProvisioningSource) -> Result<User> {
        let user = stamped(normalized(user));
        if let Some(validate) = &self.options.user.validate_user_info {
            let invalid = match source.method {
                ValidateUserInfoMethod::OAuth => source.oauth.is_none(),
                ValidateUserInfoMethod::SsoOidc | ValidateUserInfoMethod::SsoSaml => {
                    source.sso.is_none()
                }
                _ => source.method.as_str().is_empty(),
            };
            if invalid {
                return Err(Error::msg("Invalid user provisioning source"));
            }
            let context = try_current_endpoint_context().ok_or_else(|| {
                let body = serde_json::json!({
                    "code":"validation_context_missing",
                    "message":"User validation requires an endpoint context",
                });
                ApiError::from_status(StatusCode::FORBIDDEN, Some(body))
            })?;
            if let Some(rejection) = validate(ValidateUserInfoParams {
                user: user.clone(),
                action: ValidateUserInfoAction::CreateUser,
                source,
                context,
            })
            .await?
            {
                let body = serde_json::json!({"code":rejection.error,"message":rejection.error_description});
                return Err(ApiError::from_status(StatusCode::FORBIDDEN, Some(body)).into());
            }
        }
        self.create("user", user).await
    }
    async fn create_account(&self, account: DbRecord) -> Result<Account> {
        self.create("account", account).await
    }
    async fn list_sessions(&self, id: &str, only_active: bool) -> Result<Vec<Session>> {
        if self.cache.is_some() && (!self.sessions_db() || self.preserve()) {
            let tokens = self
                .refs(id)
                .await?
                .into_iter()
                .filter(|r| r.expires_at > Utc::now().timestamp_millis())
                .map(|r| r.token)
                .collect::<Vec<_>>();
            return Ok(self
                .find_sessions(&tokens, only_active)
                .await?
                .into_iter()
                .map(|s| s.session)
                .filter(|s| s.user_id == id)
                .collect());
        }
        let mut args = FindManyArgs::new("session", [Where::eq("userId", id)]);
        args.limit = Some(i64::MAX as u64);
        if only_active || self.cache.is_some() {
            args.where_clause
                .push(Where::new("expiresAt", Operator::Gt, Utc::now()))
        }
        let fields = &self.output()?.session;
        self.db()
            .find_many(args)
            .await?
            .into_iter()
            .map(|row| from_record(filter_output_fields(row, fields)))
            .collect()
    }
    async fn list_users(&self, q: ListUsersQuery) -> Result<Vec<User>> {
        self.db()
            .find_many_as(FindManyArgs {
                model: "user".into(),
                limit: q.limit,
                offset: q.offset,
                sort_by: q.sort_by,
                where_clause: q.where_clause,
                ..Default::default()
            })
            .await
    }
    async fn count_total_users(&self, ws: Vec<Where>) -> Result<u64> {
        self.db().count(WhereArgs::new("user", ws)).await
    }
    async fn delete_user(&self, id: &str) -> Result<()> {
        let refs = self.refs(id).await?;
        run_with_transaction(&self.adapter, || async {
            let row = self
                .db()
                .find_one(FindOneArgs::new("user", [Where::eq("id", id)]))
                .await?;
            if let Some(row) = &row
                && self.before("user", Delete, row.clone()).await?.is_none()
            {
                return Ok(());
            }
            self.end_sessions(Revocation::User(id, refs.clone()), true)
                .await?;
            self.delete_accounts(id).await?;
            self.db()
                .delete_many(WhereArgs::new("user", [Where::eq("id", id)]))
                .await?;
            if self.find_user_by_id(id).await?.is_some() {
                return Err(Error::msg("Failed to delete user"));
            }
            self.evict(id.into(), refs.clone()).await?;
            if let Some(row) = row {
                self.after("user", Delete, &row).await?;
            }
            Ok(())
        })
        .await
    }
    async fn create_session(&self, id: &str, o: CreateSessionOptions) -> Result<Session> {
        let mut rest = o.overrides.unwrap_or_default();
        rest.shift_remove("id");
        let now = Utc::now();
        let seconds = if o.dont_remember_me {
            86400
        } else {
            self.lifetime()
        };
        let context = try_current_endpoint_context();
        let headers = context.as_ref().map(|c| &c.headers);
        let peer = context
            .as_ref()
            .and_then(|c| c.request.as_ref())
            .and_then(|r| r.extensions().get::<better_auth_utils::PeerAddr>())
            .map(|p| p.0);
        let ip = &self.options.advanced.ip_address;
        let addr = headers
            .and_then(|h| {
                better_auth_utils::resolve_request_ip(
                    peer,
                    h,
                    &better_auth_utils::IpAddressOptions {
                        disable_ip_tracking: ip.disable_ip_tracking.unwrap_or(false),
                        ip_address_headers: ip.ip_address_headers.clone(),
                        ipv6_subnet: ip.ipv6_subnet,
                        trusted_proxies: ip.trusted_proxies.clone().unwrap_or_default(),
                        dev_or_test_fallback: false,
                    },
                )
            })
            .unwrap_or_default();
        let agent = headers
            .and_then(|h| h.get("user-agent")?.to_str().ok())
            .unwrap_or_default();
        let mut data = record! {"ipAddress"=>addr,"userAgent"=>agent};
        data.extend(rest.clone());
        data.extend(record! {
            "userId"=>id,
            "token"=>generate_id(Some(32)),
            "createdAt"=>rest.get("createdAt").cloned().unwrap_or_else(||now.into()),
            "updatedAt"=>now,
            "expiresAt"=>now+Duration::seconds(seconds)
        });
        data.extend(get_session_default_fields(&self.options)?);
        if o.override_all {
            data.extend(rest)
        }
        if !self.sessions_db() {
            data.insert("id".into(), self.generate("session").into());
        }
        let mut row = self
            .before("session", Create, data)
            .await?
            .ok_or_else(cancelled)?;
        if self.sessions_db() {
            row = self.insert("session", row).await?
        }
        let session: Session = from_record(row.clone())?;
        if o.defer_secondary_storage_writes
            && self.sessions_db()
            && !self.preserve()
            && self.cache.is_some()
        {
            let db = self.clone();
            let s = session.clone();
            queue_after_transaction_hook_with_handler(
                move || async move { db.mirror(s, false).await.map(drop) },
                |e| async move {
                    tracing::error!("Failed to mirror committed session: {e}");
                    Ok(())
                },
            )
            .await?;
        } else {
            self.mirror(session.clone(), false).await?;
        }
        self.after("session", Create, &row).await?;
        Ok(session)
    }
    async fn find_session(&self, token: &str) -> Result<Option<SessionWithUser>> {
        Ok(self.find_sessions(&[token.to_owned()], false).await?.pop())
    }
    async fn find_sessions(&self, tokens: &[String], active: bool) -> Result<Vec<SessionWithUser>> {
        let tokens: indexmap::IndexSet<_> = tokens.iter().map(String::as_str).collect();
        let mut hits = HashMap::new();
        let mut missing = vec![];
        for &token in &tokens {
            if let Some(cache) = &self.cache
                && let Some(raw) = cache.get(token).await?
            {
                let Ok(c) = serde_json::from_str::<Cached>(&raw) else {
                    continue;
                };
                let cutoff = cache
                    .get(&format!("revoked-sessions-before-{}", c.session.user_id))
                    .await?
                    .and_then(|s| s.parse::<i64>().ok())
                    .unwrap_or_default();
                if c.session.token == token && c.session.created_at.timestamp_millis() >= cutoff {
                    hits.insert(token.to_owned(), c);
                }
            } else if self.sessions_db() && !self.preserve() {
                missing.push(DbValue::from(token));
            }
        }
        if !missing.is_empty() {
            let mut args = FindManyArgs::new(
                "session",
                [Where::new("token", Operator::In, DbValue::Array(missing))],
            );
            args.limit = Some(tokens.len() as u64);
            for session in self.db().find_many_as::<Session>(args).await? {
                hits.insert(
                    session.token.clone(),
                    Cached {
                        session,
                        user: None,
                    },
                );
            }
        }
        let ids: HashSet<_> = hits
            .values()
            .filter(|c| c.user.is_none())
            .map(|c| c.session.user_id.as_str())
            .collect();
        let mut users = HashMap::new();
        if !ids.is_empty() {
            let mut args = FindManyArgs::new(
                "user",
                [Where::new(
                    "id",
                    Operator::In,
                    DbValue::Array(ids.into_iter().map(DbValue::from).collect()),
                )],
            );
            args.limit = Some(hits.len() as u64);
            for user in self.db().find_many_as::<User>(args).await? {
                users.insert(user.id.clone(), user);
            }
        }
        let fields = self.output()?;
        let mut out = vec![];
        for token in tokens {
            let Some(Cached { session, user }) = hits.remove(token) else {
                continue;
            };
            if active && session.expires_at <= Utc::now() {
                continue;
            }
            let Some(user) = user.as_ref().or_else(|| users.get(&session.user_id)) else {
                continue;
            };
            if user.id != session.user_id {
                continue;
            }
            let session = from_record(filter_output_fields(to_record(&session)?, &fields.session))?;
            let user = from_record(filter_output_fields(to_record(user)?, &fields.user))?;
            out.push(SessionWithUser { session, user });
        }
        Ok(out)
    }
    async fn update_session(&self, token: &str, data: DbRecord) -> Result<Option<Session>> {
        let Some(data) = self.before("session", Update, data).await? else {
            return Ok(None);
        };
        let row = if self.sessions_db() {
            let mut conditions = vec![Where::eq("token", token)];
            if self.preserve() {
                conditions.push(Where::new("expiresAt", Operator::Gt, Utc::now()));
            }
            let Some(row) = self
                .db()
                .update(UpdateArgs::new("session", conditions, data))
                .await?
            else {
                return Ok(None);
            };
            row
        } else {
            let Some(hit) = self.find_session(token).await? else {
                return Ok(None);
            };
            let mut r = to_record(&hit.session)?;
            r.extend(data);
            r
        };
        let s: Session = from_record(row.clone())?;
        let result = self.mirror(s.clone(), true).await;
        self.after("session", Update, &row).await?;
        Ok(result?.then_some(s))
    }
    async fn delete_session(&self, token: &str) -> Result<()> {
        self.delete_sessions(&[token.into()]).await
    }
    async fn delete_accounts(&self, id: &str) -> Result<()> {
        self.remove("account", vec![Where::eq("userId", id)]).await
    }
    async fn delete_account(&self, id: &str) -> Result<()> {
        self.remove("account", vec![Where::eq("id", id)]).await
    }
    async fn delete_user_sessions(&self, id: &str) -> Result<()> {
        let refs = self.refs(id).await?;
        self.end_sessions(Revocation::User(id, refs), false).await
    }
    async fn delete_sessions(&self, tokens: &[String]) -> Result<()> {
        self.end_sessions(Revocation::Tokens(tokens), false).await
    }
    async fn find_account_owner_by_key(&self, key: &AccountKey) -> Result<Option<AccountOwner>> {
        let Some(a) = self.find_account_by_key(key).await? else {
            return Ok(None);
        };
        let user = self.find_user_by_id(&a.user_id).await?;
        let account = Box::new(a);
        Ok(Some(match user {
            Some(u) => AccountOwner::Owned {
                user: Box::new(u),
                account,
            },
            None => AccountOwner::Orphaned { account },
        }))
    }
    async fn find_user_by_email(
        &self,
        email: &str,
        include: bool,
    ) -> Result<Option<UserWithAccounts>> {
        let Some(user) = self
            .db()
            .find_one_as::<User>(FindOneArgs::new(
                "user",
                [Where::eq("email", email.to_lowercase())],
            ))
            .await?
        else {
            return Ok(None);
        };
        // A database collation may treat distinct email addresses as equal.
        if user.email.to_lowercase() != email.to_lowercase() {
            return Ok(None);
        }
        let accounts = if include {
            self.find_accounts(&user.id).await?
        } else {
            vec![]
        };
        Ok(Some(UserWithAccounts { user, accounts }))
    }
    async fn find_user_by_id(&self, id: &str) -> Result<Option<User>> {
        self.db()
            .find_one_as(FindOneArgs::new("user", [Where::eq("id", id)]))
            .await
    }
    async fn link_account(&self, account: DbRecord) -> Result<Account> {
        self.create_account(account).await
    }
    async fn update_user(&self, id: &str, data: DbRecord) -> Result<User> {
        self.update_user_where(Where::eq("id", id), data).await
    }
    async fn update_user_by_email(&self, email: &str, data: DbRecord) -> Result<User> {
        self.update_user_where(Where::eq("email", email.to_lowercase()), data)
            .await
    }
    async fn update_password(&self, id: &str, password: &str) -> Result<()> {
        if let Some(data) = self
            .before("account", Update, record! {"password"=>password})
            .await?
        {
            let n = self
                .db()
                .update_many(UpdateArgs::new("account", credential(id), data.clone()))
                .await?;
            if n > 0 {
                self.after("account", Update, &data).await?
            }
        }
        Ok(())
    }
    async fn find_accounts(&self, id: &str) -> Result<Vec<Account>> {
        let mut args = FindManyArgs::new("account", [Where::eq("userId", id)]);
        args.limit = Some(i64::MAX as u64);
        self.db().find_many_as(args).await
    }
    async fn find_credential_account(&self, id: &str) -> Result<Option<Account>> {
        self.db()
            .find_one_as(FindOneArgs::new("account", credential(id)))
            .await
    }
    async fn find_account_by_key(&self, key: &AccountKey) -> Result<Option<Account>> {
        let mut args = FindManyArgs::new(
            "account",
            [
                Where::eq("accountId", &key.account_id),
                Where::eq("providerId", &key.provider_id),
            ],
        );
        args.limit = Some(2);
        let mut rows = self.db().find_many_as(args).await?;
        if rows.len() > 1 {
            return Err(BetterAuthError::new(format!("Multiple accounts match the same accountId for provider {}. Resolve duplicate account identities before continuing.",key.provider_id)).into());
        }
        Ok(rows.pop())
    }
    async fn find_account_by_user_id(&self, id: &str) -> Result<Vec<Account>> {
        self.find_accounts(id).await
    }
    async fn update_account(&self, id: &str, data: DbRecord) -> Result<Account> {
        let data = self
            .before("account", Update, data)
            .await?
            .ok_or_else(cancelled)?;
        let row = self
            .db()
            .update(UpdateArgs::new("account", [Where::eq("id", id)], data))
            .await?
            .ok_or_else(|| Error::msg("Account not found"))?;
        self.after("account", Update, &row).await?;
        from_record(row)
    }
    async fn create_verification_value(&self, data: DbRecord) -> Result<Option<Verification>> {
        self.create_value(data).await
    }
    async fn find_verification_value(&self, id: &str) -> Result<Option<Verification>> {
        self.find_value(id).await
    }
    async fn delete_verification_by_identifier(&self, id: &str) -> Result<()> {
        self.delete_value(id).await
    }
    async fn consume_verification_value(&self, id: &str) -> Result<Option<Verification>> {
        self.consume_value(id).await
    }
    async fn reserve_verification_value(
        &self,
        id: &str,
        value: &str,
        expires_at: DateTime<Utc>,
    ) -> Result<bool> {
        self.reserve_value(id, value, expires_at).await
    }
    async fn update_verification_by_identifier(
        &self,
        id: &str,
        data: DbRecord,
    ) -> Result<Option<Verification>> {
        self.update_value(id, data).await
    }
    async fn refresh_user_sessions(&self, user: &User) -> Result<()> {
        let Some(cache) = &self.cache else {
            return Ok(());
        };
        let _guard = self
            .lock(&format!("sessions:{}", user.id))
            .lock_owned()
            .await;
        for r in self.refs(&user.id).await? {
            if r.expires_at <= Utc::now().timestamp_millis() {
                continue;
            }
            let Some(mut hit) = cache
                .get(&r.token)
                .await?
                .and_then(|s| serde_json::from_str::<Cached>(&s).ok())
            else {
                continue;
            };
            if hit.session.user_id != user.id {
                continue;
            }
            hit.user = Some(user.clone());
            let seconds = ttl(hit.session.expires_at);
            if seconds > 0 {
                cache
                    .set(&r.token, &serde_json::to_string(&hit)?, Some(seconds))
                    .await?
            } else {
                cache.delete(&r.token).await?
            }
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::OnceLock;

    /// Lets another instance revoke a token right before it is written.
    #[derive(Default)]
    struct Racing {
        data: MemorySecondaryStorage,
        revoke: Mutex<Option<(InternalAdapterImpl, String)>>,
    }
    #[async_trait]
    impl SecondaryStorage for Racing {
        async fn get(&self, k: &str) -> Result<Option<String>> {
            self.data.get(k).await
        }
        async fn set(&self, k: &str, v: &str, t: Option<u64>) -> Result<()> {
            let revoke = self.revoke.lock().unwrap().take_if(|(_, token)| token == k);
            if let Some((db, token)) = revoke {
                db.delete_session(&token).await?;
            }
            self.data.set(k, v, t).await
        }
        async fn delete(&self, k: &str) -> Result<()> {
            self.data.delete(k).await
        }
        async fn get_and_delete(&self, k: &str) -> Result<Option<String>> {
            self.data.get_and_delete(k).await
        }
        async fn increment(&self, k: &str, t: u64) -> Result<u64> {
            self.data.increment(k, t).await
        }
    }

    fn options(preserve: bool) -> (BetterAuthOptions, Arc<Racing>) {
        let store = Arc::new(Racing::default());
        let mut o = BetterAuthOptions {
            secondary_storage: Some(store.clone()),
            ..Default::default()
        };
        o.session.store_session_in_database = Some(true);
        o.session.preserve_session_in_database = Some(preserve);
        (o, store)
    }
    fn adapter(o: &BetterAuthOptions) -> InternalAdapterImpl {
        let db = MemoryDb::default().adapter(o.clone()).unwrap();
        InternalAdapterImpl::new(db, o.clone())
    }
    async fn issue(db: &InternalAdapterImpl) -> Session {
        db.create_session("ada", Default::default()).await.unwrap()
    }
    async fn refresh(db: &InternalAdapterImpl, token: &str) -> Result<Option<Session>> {
        let at = Utc::now() + Duration::days(14);
        db.update_session(token, record! {"expiresAt"=>at}).await
    }
    async fn assert_revoked(db: &InternalAdapterImpl, store: &Racing, token: &str) {
        assert!(store.get(token).await.unwrap().is_none());
        assert!(db.refs("ada").await.unwrap().is_empty());
        assert!(db.find_session(token).await.unwrap().is_none());
    }

    /// The token is evicted before the row is deleted, so a refresh in between
    /// finds the row and writes the token again.
    #[tokio::test]
    async fn refresh_between_eviction_and_deletion_does_not_restore_the_token() {
        for preserve in [false, true] {
            let (mut o, store) = options(preserve);
            let shared = Arc::new(OnceLock::<InternalAdapterImpl>::new());
            let refresher = shared.clone();
            o.database_hooks.session.delete.before =
                Some(AsyncCallback::from_async(move |hook: HookData| {
                    let db = refresher.get().unwrap().clone();
                    async move {
                        let token = hook.data["token"].as_str().unwrap();
                        assert!(refresh(&db, token).await?.is_some());
                        Ok(HookDecision::Continue)
                    }
                }));
            let db = adapter(&o);
            assert!(shared.set(db.clone()).is_ok());
            let s = issue(&db).await;
            db.delete_session(&s.token).await.unwrap();
            assert_revoked(&db, &store, &s.token).await;
        }
    }

    /// Instances in other processes do not share the lock.
    #[tokio::test]
    async fn refresh_withdraws_a_token_that_another_instance_revoked() {
        for preserve in [false, true] {
            let (o, store) = options(preserve);
            let db = adapter(&o);
            let s = issue(&db).await;
            let other = InternalAdapterImpl::new(db.adapter.clone(), o);
            *store.revoke.lock().unwrap() = Some((other, s.token.clone()));
            assert!(refresh(&db, &s.token).await.unwrap().is_none());
            assert!(store.revoke.lock().unwrap().is_none());
            assert_revoked(&db, &store, &s.token).await;
        }
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 4)]
    async fn concurrent_refreshes_never_restore_a_revoked_session() {
        for preserve in [false, true] {
            let (o, store) = options(preserve);
            let db = adapter(&o);
            for round in 0..150 {
                let s = issue(&db).await;
                let mut tasks = tokio::task::JoinSet::new();
                for _ in 0..3 {
                    let (db, token) = (db.clone(), s.token.clone());
                    tasks.spawn(async move { refresh(&db, &token).await.map(drop) });
                }
                let (db_, token) = (db.clone(), s.token.clone());
                tasks.spawn(async move {
                    match round % 2 {
                        0 => db_.delete_session(&token).await,
                        _ => db_.delete_user_sessions("ada").await,
                    }
                });
                for result in tasks.join_all().await {
                    result.unwrap();
                }
                assert_revoked(&db, &store, &s.token).await;
            }
        }
    }

    #[tokio::test]
    async fn refresh_updates_the_stored_token() {
        for preserve in [false, true] {
            let (o, store) = options(preserve);
            let db = adapter(&o);
            let s = issue(&db).await;
            let updated = refresh(&db, &s.token).await.unwrap().unwrap();
            assert!(updated.expires_at > s.expires_at);
            let stored = store.get(&s.token).await.unwrap().unwrap();
            let stored: Cached = serde_json::from_str(&stored).unwrap();
            let millis = updated.expires_at.timestamp_millis();
            assert_eq!(stored.session.expires_at.timestamp_millis(), millis);
            assert_eq!(db.refs("ada").await.unwrap().len(), 1);
        }
    }
}
