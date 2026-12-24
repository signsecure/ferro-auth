use crate::common::*;
use async_trait::async_trait;
use better_auth_adapters::*;
use better_auth_core::{
    context::run_with_transaction,
    db::DbRecord,
    db::adapter::*,
    error::{Error, Result},
    record,
    types::*,
};
use chrono::{Duration, Utc};
use futures::future::join_all;
use serde_json::{Value, json};
use std::sync::{
    Arc, Mutex,
    atomic::{AtomicBool, AtomicUsize, Ordering::SeqCst},
};

#[derive(Default)]
struct Store {
    data: MemorySecondaryStorage,
    fail_reads: AtomicBool,
    fail_writes: AtomicBool,
    ttls: Mutex<Vec<(String, Option<u64>)>>,
    takes: AtomicUsize,
}
#[async_trait]
impl SecondaryStorage for Store {
    async fn get(&self, k: &str) -> Result<Option<String>> {
        if self.fail_reads.load(SeqCst) {
            return Err(Error::msg(format!("read failed {k}")));
        }
        self.data.get(k).await
    }
    async fn set(&self, k: &str, v: &str, t: Option<u64>) -> Result<()> {
        if self.fail_writes.load(SeqCst) {
            return Err(Error::msg(format!("write failed {k} {v}")));
        }
        self.ttls.lock().unwrap().push((k.into(), t));
        self.data.set(k, v, t).await
    }
    async fn delete(&self, k: &str) -> Result<()> {
        if self.fail_writes.load(SeqCst) {
            return Err(Error::msg(format!("delete failed {k}")));
        }
        self.data.delete(k).await
    }
    async fn get_and_delete(&self, k: &str) -> Result<Option<String>> {
        self.takes.fetch_add(1, SeqCst);
        self.data.get_and_delete(k).await
    }
    async fn increment(&self, k: &str, t: u64) -> Result<u64> {
        self.data.increment(k, t).await
    }
}
struct Setup {
    store: Arc<Store>,
    db: InternalAdapterImpl,
    a: Arc<dyn DbAdapter>,
}
impl Setup {
    async fn options(mut o: BetterAuthOptions, both: bool, preserve: bool) -> Self {
        let store = Arc::new(Store::default());
        o.secondary_storage = Some(store.clone());
        o.session.store_session_in_database = Some(both);
        o.session.preserve_session_in_database = Some(preserve);
        o.verification.store_in_database = Some(both);
        let a: Arc<dyn DbAdapter> = memory(o.clone());
        let db = InternalAdapterImpl::new(a.clone(), o);
        user(&db).await;
        Self { store, db, a }
    }
    async fn new(both: bool) -> Self {
        Self::options(config(), both, false).await
    }
    async fn issue(&self) -> Session {
        self.db
            .create_session("ada", Default::default())
            .await
            .unwrap()
    }
    async fn cached(&self, k: &str) -> bool {
        self.store.get(k).await.unwrap().is_some()
    }
    async fn read(&self, k: &str) -> Value {
        serde_json::from_str(&self.store.get(k).await.unwrap().unwrap()).unwrap()
    }
    async fn write(&self, k: &str, data: Value) {
        self.store.set(k, &data.to_string(), None).await.unwrap()
    }
    async fn store_value(&self) -> Verification {
        self.db
            .create_verification_value(verification("key", "123"))
            .await
            .unwrap()
            .unwrap()
    }
    async fn value(&self) -> Option<Verification> {
        self.db.find_verification_value("key").await.unwrap()
    }
}
const INDEX: &str = "active-sessions-ada";
const KEY: &str = "verification:key";
fn before_veto() -> AsyncCallback<HookData, HookDecision> {
    AsyncCallback::from_async(|_| async { Ok(HookDecision::Cancel) })
}
fn fail_after() -> AsyncCallback<HookData> {
    AsyncCallback::from_async(|_| async { Err(Error::msg("after failed")) })
}
fn count_after(n: &Arc<AtomicUsize>) -> AsyncCallback<HookData> {
    let n = n.clone();
    AsyncCallback::from_async(move |_| {
        n.fetch_add(1, SeqCst);
        async { Ok(()) }
    })
}
#[tokio::test]
async fn string_cache_roundtrip() {
    let f = Setup::new(false).await;
    let s = f.issue().await;
    assert!(f.cached(&s.token).await);
    assert!(f.cached(INDEX).await);
    assert_eq!(
        f.db.find_session(&s.token).await.unwrap().unwrap().user.id,
        "ada"
    );
    f.db.update_user("ada", record! {"name"=>"Grace"})
        .await
        .unwrap();
    assert_eq!(
        f.db.find_session(&s.token)
            .await
            .unwrap()
            .unwrap()
            .user
            .name,
        "Grace"
    );
    f.db.delete_session(&s.token).await.unwrap();
    assert!(!f.cached(&s.token).await);
    assert!(!f.cached(INDEX).await)
}
#[tokio::test]
async fn ttl_is_floored() {
    let mut o = config();
    o.session.expires_in = Some(61);
    let f = Setup::options(o, false, false).await;
    let s = f.issue().await;
    let ttls = f.store.ttls.lock().unwrap();
    assert_eq!(ttls.len(), 2);
    assert!(
        ttls.iter()
            .all(|(k, t)| (k == INDEX || k == &s.token) && matches!(t, Some(60..=61)))
    )
}
#[tokio::test]
async fn override_created_at() {
    let f = Setup::new(false).await;
    let date = Utc::now() - Duration::days(1);
    let s =
        f.db.create_session(
            "ada",
            CreateSessionOptions {
                overrides: Some(record! {"id"=>"fixed","createdAt"=>date}),
                ..Default::default()
            },
        )
        .await
        .unwrap();
    assert_ne!(s.id, "fixed");
    assert_eq!(s.created_at.timestamp_millis(), date.timestamp_millis())
}
#[tokio::test]
async fn override_without_created_at() {
    let f = Setup::new(false).await;
    let s =
        f.db.create_session(
            "ada",
            CreateSessionOptions {
                overrides: Some(record! {"userAgent"=>"agent"}),
                ..Default::default()
            },
        )
        .await
        .unwrap();
    assert_eq!(s.user_agent.as_deref(), Some("agent"));
    assert!((Utc::now() - s.created_at).num_seconds() < 5)
}
#[tokio::test]
async fn no_zero_ttl() {
    let f = Setup::new(false).await;
    let s =
        f.db.create_session(
            "ada",
            CreateSessionOptions {
                override_all: true,
                overrides: Some(record! {"expiresAt"=>Utc::now()+Duration::milliseconds(450)}),
                ..Default::default()
            },
        )
        .await
        .unwrap();
    assert!(!f.cached(&s.token).await);
    assert!(!f.cached(INDEX).await);
    assert!(f.store.ttls.lock().unwrap().is_empty())
}
async fn eviction(both: bool, preserve: bool) {
    let f = Setup::options(config(), both, preserve).await;
    let s = f.issue().await;
    f.store.delete(&s.token).await.unwrap();
    let expected = both && !preserve;
    assert_eq!(
        f.db.find_session(&s.token).await.unwrap().is_some(),
        expected
    );
    assert_eq!(
        f.db.find_sessions(&[s.token], false).await.unwrap().len(),
        usize::from(expected)
    )
}
#[tokio::test]
async fn fallback_eviction() {
    eviction(true, false).await
}
#[tokio::test]
async fn preserved_never_fallback() {
    eviction(true, true).await
}
#[tokio::test]
async fn storage_only_eviction() {
    eviction(false, false).await
}
#[tokio::test]
async fn mixed_sessions_in_input_order_beyond_limit() {
    let mut o = config();
    o.advanced.database.default_find_many_limit = Some(1);
    let f = Setup::options(o, true, false).await;
    let s = f.issue().await;
    let t = f.issue().await;
    f.store.delete(&t.token).await.unwrap();
    let hits =
        f.db.find_sessions(&[t.token.clone(), s.token.clone(), t.token.clone()], true)
            .await
            .unwrap();
    assert_eq!(hits.len(), 2);
    assert_eq!(hits[0].session.token, t.token);
    assert_eq!(hits[1].session.token, s.token);
}
#[tokio::test]
async fn db_only_input_order_orphans_and_duplicates() {
    let mut o = config();
    o.advanced.database.default_find_many_limit = Some(1);
    let db = internal(o);
    user(&db).await;
    let mut tokens = vec![];
    for id in ["ada", "missing", "ada"] {
        tokens.push(
            db.create_session(id, Default::default())
                .await
                .unwrap()
                .token,
        )
    }
    tokens.reverse();
    tokens.push(tokens[0].clone());
    let hits = db.find_sessions(&tokens, true).await.unwrap();
    assert_eq!(hits.len(), 2);
    assert_eq!(hits[0].session.token, tokens[0]);
    assert_eq!(hits[1].session.token, tokens[2])
}
#[tokio::test]
async fn expired_cache_never_replaced() {
    let f = Setup::new(true).await;
    let s = f.issue().await;
    let mut hit = f.read(&s.token).await;
    hit["session"]["expiresAt"] = json!(Utc::now() - Duration::minutes(2));
    f.write(&s.token, hit).await;
    assert!(
        f.db.find_sessions(std::slice::from_ref(&s.token), true)
            .await
            .unwrap()
            .is_empty()
    );
    f.store.set(&s.token, "broken", None).await.unwrap();
    assert!(f.db.find_session(&s.token).await.unwrap().is_none())
}
async fn corrupt(value: Option<&str>) {
    let f = Setup::new(false).await;
    let s = f.issue().await;
    let t = f.issue().await;
    if let Some(v) = value {
        f.store.set(&s.token, v, None).await.unwrap()
    } else {
        f.store.delete(&s.token).await.unwrap()
    }
    let sessions = f.db.list_sessions("ada", true).await.unwrap();
    assert_eq!(sessions.len(), 1);
    assert_eq!(sessions[0].token, t.token);
    f.store.delete(&t.token).await.unwrap();
    assert!(f.db.list_sessions("ada", false).await.unwrap().is_empty());
    f.db.delete_session(&s.token).await.unwrap()
}
#[tokio::test]
async fn skips_missing() {
    corrupt(None).await
}
#[tokio::test]
async fn skips_wrong_structure() {
    corrupt(Some("{}")).await
}
#[tokio::test]
async fn skips_invalid_json() {
    corrupt(Some("invalid{{")).await
}
#[tokio::test]
async fn skips_null() {
    corrupt(Some("null")).await
}
#[tokio::test]
async fn cache_missing_user() {
    let f = Setup::new(false).await;
    let s = f.issue().await;
    let mut raw = f.read(&s.token).await;
    raw["user"] = Value::Null;
    f.write(&s.token, raw).await;
    assert_eq!(
        f.db.find_session(&s.token)
            .await
            .unwrap()
            .unwrap()
            .user
            .name,
        "Ada"
    );
    assert_eq!(
        f.db.find_sessions(&[s.token], true).await.unwrap()[0]
            .user
            .id,
        "ada"
    )
}
#[tokio::test]
async fn update_expiry_and_index() {
    let f = Setup::new(false).await;
    let s = f.issue().await;
    let next = Utc::now() + Duration::minutes(10);
    f.db.update_session(&s.token, record! {"expiresAt"=>next})
        .await
        .unwrap();
    assert_eq!(f.read(INDEX).await[0]["expiresAt"], next.timestamp_millis());
    assert_eq!(
        f.db.find_session(&s.token)
            .await
            .unwrap()
            .unwrap()
            .session
            .expires_at
            .timestamp_millis(),
        next.timestamp_millis()
    )
}
#[tokio::test]
async fn index_deduplicates() {
    let f = Setup::new(false).await;
    f.issue().await;
    let refs = f.read(INDEX).await;
    f.write(INDEX, json!([refs[0], refs[0]])).await;
    assert_eq!(f.db.list_sessions("ada", false).await.unwrap().len(), 1)
}
#[tokio::test]
async fn deletes_both() {
    let f = Setup::new(true).await;
    let s = f.issue().await;
    f.db.delete_user_sessions("ada").await.unwrap();
    assert_eq!(f.a.count(WhereArgs::new("session", [])).await.unwrap(), 0);
    assert!(!f.cached(&s.token).await);
    assert!(f.db.find_session(&s.token).await.unwrap().is_none())
}
#[tokio::test]
async fn end_preserved_sessions_with_hook() {
    let n = Arc::new(AtomicUsize::new(0));
    let mut o = config();
    o.database_hooks.session.delete.after = Some(count_after(&n));
    let f = Setup::options(o, true, true).await;
    let s = f.issue().await;
    f.db.delete_session(&s.token).await.unwrap();
    assert!(f.db.find_session(&s.token).await.unwrap().is_none());
    assert_eq!(n.load(SeqCst), 1);
    let stored: Session =
        f.a.find_one_as(FindOneArgs::new("session", []))
            .await
            .unwrap()
            .unwrap();
    assert!(stored.expires_at <= Utc::now())
}
#[tokio::test]
async fn veto_user_deletion() {
    let mut o = config();
    o.database_hooks.user.delete.before = Some(before_veto());
    let f = Setup::options(o, true, false).await;
    let s = f.issue().await;
    f.db.delete_user("ada").await.unwrap();
    assert!(f.cached(&s.token).await);
    assert!(f.cached(INDEX).await)
}
#[tokio::test]
async fn veto_session_deletion() {
    let mut o = config();
    o.database_hooks.session.delete.before = Some(before_veto());
    let f = Setup::options(o, true, false).await;
    let s = f.issue().await;
    f.db.delete_user_sessions("ada").await.unwrap();
    assert!(f.cached(&s.token).await);
    assert!(f.cached(INDEX).await);
    f.db.delete_user("ada").await.unwrap();
    assert!(!f.cached(&s.token).await)
}
#[tokio::test]
async fn delete_after_error_still_revokes() {
    for both in [true, false] {
        let mut o = config();
        o.database_hooks.user.delete.after = Some(fail_after());
        let f = Setup::options(o, both, false).await;
        let s = f.issue().await;
        assert!(f.db.delete_user("ada").await.is_err());
        assert!(!f.cached(&s.token).await)
    }
}
#[tokio::test]
async fn session_after_error_still_revokes() {
    for preserve in [true, false] {
        let mut o = config();
        o.database_hooks.session.delete.after = Some(fail_after());
        let f = Setup::options(o, true, preserve).await;
        let s = f.issue().await;
        assert!(f.db.delete_user_sessions("ada").await.is_err());
        assert!(!f.cached(&s.token).await)
    }
}
#[tokio::test]
async fn token_absent_from_index_is_revoked() {
    for both in [true, false] {
        let f = Setup::new(both).await;
        let s =
            f.db.create_session(
                "ada",
                CreateSessionOptions {
                    overrides: Some(record! {"createdAt"=>Utc::now()-Duration::minutes(1)}),
                    ..Default::default()
                },
            )
            .await
            .unwrap();
        f.store.delete(INDEX).await.unwrap();
        f.db.delete_user_sessions("ada").await.unwrap();
        assert!(f.db.find_session(&s.token).await.unwrap().is_none());
        assert!(
            f.store
                .ttls
                .lock()
                .unwrap()
                .iter()
                .any(|(key, t)| key == "revoked-sessions-before-ada" && *t == Some(604800))
        );
    }
}
#[tokio::test]
async fn revoke_unindexed_on_user_delete() {
    let f = Setup::new(false).await;
    let s =
        f.db.create_session(
            "ada",
            CreateSessionOptions {
                overrides: Some(record! {"createdAt"=>Utc::now()-Duration::minutes(1)}),
                ..Default::default()
            },
        )
        .await
        .unwrap();
    f.store.delete(INDEX).await.unwrap();
    f.db.delete_user("ada").await.unwrap();
    assert!(f.db.find_session(&s.token).await.unwrap().is_none())
}
#[tokio::test]
async fn deferred_delete_rollback_then_commit() {
    let f = Setup::new(true).await;
    let s = f.issue().await;
    run_with_transaction(&f.a, || async {
        f.db.delete_user_sessions("ada").await?;
        assert!(f.cached(&s.token).await);
        Err::<(), _>(Error::msg("rollback"))
    })
    .await
    .unwrap_err();
    assert!(f.cached(&s.token).await);
    run_with_transaction(&f.a, || f.db.delete_user_sessions("ada"))
        .await
        .unwrap();
    assert!(!f.cached(&s.token).await)
}
fn deferred() -> CreateSessionOptions {
    CreateSessionOptions {
        defer_secondary_storage_writes: true,
        ..Default::default()
    }
}
#[tokio::test]
async fn deferred_create_rollback_then_commit() {
    let f = Setup::new(true).await;
    run_with_transaction(&f.a, || async {
        let s = f.db.create_session("ada", deferred()).await?;
        assert!(!f.cached(&s.token).await);
        Err::<(), _>(Error::msg("rollback"))
    })
    .await
    .unwrap_err();
    assert!(!f.cached(INDEX).await);
    let s = run_with_transaction(&f.a, || f.db.create_session("ada", deferred()))
        .await
        .unwrap();
    assert!(f.cached(&s.token).await)
}
#[tokio::test]
async fn secondary_only_write_in_transaction() {
    let f = Setup::new(false).await;
    run_with_transaction(&f.a, || async {
        let s = f.db.create_session("ada", deferred()).await?;
        assert!(f.cached(&s.token).await);
        Ok(())
    })
    .await
    .unwrap();
    f.store.fail_writes.store(true, SeqCst);
    assert!(
        run_with_transaction(&f.a, || f.db.create_session("ada", deferred()))
            .await
            .is_err()
    )
}
#[tokio::test]
async fn later_session_survives_deferred_deletion() {
    let f = Setup::new(true).await;
    let old = f.issue().await;
    let next = run_with_transaction(&f.a, || async {
        f.db.delete_user_sessions("ada").await?;
        Ok(f.issue().await)
    })
    .await
    .unwrap();
    assert!(!f.cached(&old.token).await);
    assert!(f.db.find_session(&next.token).await.unwrap().is_some())
}
#[tokio::test]
async fn snapshot_failure_preserves_rows() {
    let f = Setup::new(true).await;
    let s = f.issue().await;
    f.store.fail_reads.store(true, SeqCst);
    assert!(f.db.delete_user_sessions("ada").await.is_err());
    assert_eq!(f.a.count(WhereArgs::new("session", [])).await.unwrap(), 1);
    assert!(f.store.data.get(&s.token).await.unwrap().is_some())
}
#[tokio::test]
async fn failed_eviction_is_reported() {
    for (both, preserve) in [(false, false), (true, false), (true, true)] {
        let f = Setup::options(config(), both, preserve).await;
        let s = f.issue().await;
        f.store.fail_writes.store(true, SeqCst);
        assert!(f.db.delete_user_sessions("ada").await.is_err());
        assert!(f.cached(&s.token).await)
    }
}
#[tokio::test]
async fn eviction_failure_runs_user_after() {
    let n = Arc::new(AtomicUsize::new(0));
    let mut o = config();
    o.database_hooks.user.delete.after = Some(count_after(&n));
    let f = Setup::options(o, true, false).await;
    f.issue().await;
    f.store.fail_writes.store(true, SeqCst);
    assert!(f.db.delete_user("ada").await.is_err());
    assert_eq!(n.load(SeqCst), 1)
}
#[tokio::test]
async fn request_error_redacts_session_token() {
    let f = Setup::new(true).await;
    let s = f.issue().await;
    f.store.fail_reads.store(true, SeqCst);
    let e = f.db.find_session(&s.token).await.unwrap_err();
    assert!(!format!("{e:?} {e}").contains(&s.token))
}
#[tokio::test]
async fn refresh_failure_redacts_session_and_user() {
    let f = Setup::new(true).await;
    let s = f.issue().await;
    let user = f.db.find_user_by_id("ada").await.unwrap().unwrap();
    f.store.fail_writes.store(true, SeqCst);
    let e = f.db.refresh_user_sessions(&user).await.unwrap_err();
    let text = format!("{e:?} {e}");
    assert!(!text.contains(&s.token));
    assert!(!text.contains(&user.email))
}
#[tokio::test]
async fn wrapped_storage_redacts_and_is_idempotent() {
    let store = Arc::new(Store::default());
    store.fail_reads.store(true, SeqCst);
    let a = wrap_secondary_storage(store);
    let b = wrap_secondary_storage(a.clone());
    assert!(Arc::ptr_eq(&a, &b));
    for s in [a, b] {
        let e = s.get("secret-token").await.unwrap_err();
        assert!(!format!("{e:?} {e}").contains("secret-token"))
    }
}
#[tokio::test]
async fn after_commit_failed_mirror_keeps_db_session() {
    let f = Setup::new(true).await;
    f.store.fail_writes.store(true, SeqCst);
    let s = run_with_transaction(&f.a, || f.db.create_session("ada", deferred()))
        .await
        .unwrap();
    assert!(f.db.find_session(&s.token).await.unwrap().is_some())
}

#[tokio::test]
async fn verification_secondary_only() {
    let f = Setup::new(false).await;
    let v = f.store_value().await;
    assert_eq!(f.value().await.unwrap().id, v.id);
    assert!(f.cached(KEY).await);
    assert!(f.a.count(WhereArgs::new("verification", [])).await.is_err());
    f.db.delete_verification_by_identifier("key").await.unwrap();
    assert!(!f.cached(KEY).await);
    assert!(f.value().await.is_none())
}
#[tokio::test]
async fn verification_both_and_fallback() {
    let f = Setup::new(true).await;
    let v = f.store_value().await;
    assert_eq!(
        f.a.count(WhereArgs::new("verification", [])).await.unwrap(),
        1
    );
    assert!(f.cached(KEY).await);
    f.store.delete(KEY).await.unwrap();
    assert_eq!(f.value().await.unwrap().id, v.id)
}
#[tokio::test]
async fn verification_ttl() {
    let f = Setup::new(false).await;
    f.store_value().await;
    assert!(
        f.store
            .ttls
            .lock()
            .unwrap()
            .iter()
            .any(|(k, t)| k == KEY && matches!(t, Some(119..=120)))
    )
}
#[tokio::test]
async fn verification_dates_preserve_string_fields() {
    let f = Setup::new(false).await;
    let value = "2020-03-30T01:02:03.000Z";
    let v =
        f.db.create_verification_value(verification("key", value))
            .await
            .unwrap()
            .unwrap();
    for _ in 0..2 {
        let read = f.value().await.unwrap();
        assert_eq!(read.value, value);
        assert_eq!(read.created_at, v.created_at);
        assert_eq!(read.updated_at, v.updated_at);
        assert_eq!(read.expires_at, v.expires_at)
    }
}
#[tokio::test]
async fn verification_after_hook_sees_cache_update() {
    for transaction in [false, true] {
        let mut o = config();
        let store = Arc::new(Store::default());
        o.secondary_storage = Some(store.clone());
        o.verification.store_in_database = Some(true);
        let a: Arc<dyn DbAdapter> = memory(o.clone());
        let reader = a.clone();
        o.database_hooks.verification.update.after =
            Some(AsyncCallback::from_async(move |h: HookData| {
                let s = store.clone();
                let r = reader.clone();
                async move {
                    assert_eq!(h.data["value"], "new".into());
                    let v: Verification = serde_json::from_str(&s.get(KEY).await?.unwrap())?;
                    assert_eq!(v.value, "new");
                    let row = r
                        .find_one(FindOneArgs::new("verification", []))
                        .await?
                        .unwrap();
                    assert_eq!(row["value"], "new".into());
                    Ok(())
                }
            }));
        let db = InternalAdapterImpl::new(a.clone(), o);
        db.create_verification_value(verification("key", "old"))
            .await
            .unwrap();
        let update = || db.update_verification_by_identifier("key", record! {"value"=>"new"});
        let hit = if transaction {
            run_with_transaction(&a, update).await
        } else {
            update().await
        };
        assert_eq!(hit.unwrap().unwrap().value, "new")
    }
}
#[tokio::test]
async fn update_after_failure_keeps_cache_current() {
    let mut o = config();
    o.database_hooks.verification.update.after = Some(fail_after());
    let f = Setup::options(o, true, false).await;
    f.store_value().await;
    assert!(
        f.db.update_verification_by_identifier("key", record! {"value"=>"new"})
            .await
            .is_err()
    );
    assert_eq!(f.value().await.unwrap().value, "new")
}
#[tokio::test]
async fn cache_write_error_still_runs_after() {
    let n = Arc::new(AtomicUsize::new(0));
    let mut o = config();
    o.database_hooks.verification.update.after = Some(count_after(&n));
    let f = Setup::options(o, true, false).await;
    f.store_value().await;
    f.store.fail_writes.store(true, SeqCst);
    assert!(
        f.db.update_verification_by_identifier("key", record! {"value"=>"new"})
            .await
            .is_err()
    );
    assert_eq!(n.load(SeqCst), 1);
    let row =
        f.a.find_one(FindOneArgs::new("verification", []))
            .await
            .unwrap()
            .unwrap();
    assert_eq!(row["value"], "new".into())
}
#[tokio::test]
async fn missing_verification_update_no_after() {
    for both in [true, false] {
        let n = Arc::new(AtomicUsize::new(0));
        let mut o = config();
        o.database_hooks.verification.update.after = Some(count_after(&n));
        let f = Setup::options(o, both, false).await;
        assert!(
            f.db.update_verification_by_identifier("none", DbRecord::new())
                .await
                .unwrap()
                .is_none()
        );
        assert_eq!(n.load(SeqCst), 0)
    }
}
#[tokio::test]
async fn db_missing_keeps_cache_copy() {
    let f = Setup::new(true).await;
    let v = f.store_value().await;
    f.a.delete_many(WhereArgs::new("verification", []))
        .await
        .unwrap();
    assert!(
        f.db.update_verification_by_identifier("key", record! {"value"=>"updated"})
            .await
            .unwrap()
            .is_none()
    );
    assert_eq!(f.value().await.unwrap().value, v.value)
}
#[tokio::test]
async fn storage_gone_update_none() {
    let f = Setup::new(false).await;
    f.store_value().await;
    f.store.delete(KEY).await.unwrap();
    assert!(
        f.db.update_verification_by_identifier("key", record! {"value"=>"new"})
            .await
            .unwrap()
            .is_none()
    )
}
#[tokio::test]
async fn consume_uses_atomic_take() {
    let f = Setup::new(false).await;
    let v = f.store_value().await;
    let results = join_all((0..8).map(|_| f.db.consume_verification_value("key"))).await;
    let hits = results
        .into_iter()
        .filter_map(|x| x.unwrap())
        .collect::<Vec<_>>();
    assert_eq!(hits.len(), 1);
    assert_eq!(hits[0].expires_at, v.expires_at);
    assert_eq!(f.store.takes.load(SeqCst), 8)
}
#[tokio::test]
async fn consume_expired_or_malformed() {
    let f = Setup::new(false).await;
    for date in [
        json!(Utc::now() - Duration::minutes(1)),
        json!("not-a-date"),
    ] {
        f.store_value().await;
        let mut raw = f.read(KEY).await;
        raw["expiresAt"] = date;
        f.write(KEY, raw).await;
        assert!(
            f.db.consume_verification_value("key")
                .await
                .unwrap()
                .is_none()
        );
        assert!(!f.cached(KEY).await)
    }
}
#[tokio::test]
async fn reserve_fails_closed() {
    let f = Setup::new(false).await;
    let e =
        f.db.reserve_verification_value("key", "v", Utc::now() + Duration::minutes(1))
            .await
            .unwrap_err();
    assert!(
        e.to_string()
            .contains("requires database-backed verification storage")
    );
    assert!(!f.cached(KEY).await)
}
#[tokio::test]
async fn veto_verification_creation_no_cache() {
    for both in [true, false] {
        let mut o = config();
        o.database_hooks.verification.create.before = Some(before_veto());
        let f = Setup::options(o, both, false).await;
        assert!(
            f.db.create_verification_value(verification("key", "v"))
                .await
                .unwrap()
                .is_none()
        );
        assert!(!f.cached(KEY).await)
    }
}

#[tokio::test]
async fn veto_keeps_database_row_but_token_is_evicted() {
    for both in [false, true] {
        let mut o = config();
        o.database_hooks.session.delete.before = Some(before_veto());
        let f = Setup::options(o, both, false).await;
        let s = f.issue().await;
        f.db.delete_session(&s.token).await.unwrap();
        assert!(!f.cached(&s.token).await);
        assert!(!f.cached(INDEX).await);
        assert_eq!(f.db.find_session(&s.token).await.unwrap().is_some(), both);
        if both {
            assert_eq!(f.a.count(WhereArgs::new("session", [])).await.unwrap(), 1)
        }
    }
}
#[tokio::test]
async fn cache_only_deletes_and_consumes_bypass_database_hooks() {
    let mut o = config();
    o.database_hooks.verification.delete.before = Some(before_veto());
    o.database_hooks.verification.delete.after = Some(fail_after());
    o.database_hooks.session.delete.before = Some(before_veto());
    o.database_hooks.session.delete.after = Some(fail_after());
    let f = Setup::options(o, false, false).await;
    f.store_value().await;
    f.db.delete_verification_by_identifier("key").await.unwrap();
    assert!(!f.cached(KEY).await);
    f.store_value().await;
    assert!(
        f.db.consume_verification_value("key")
            .await
            .unwrap()
            .is_some()
    );
    assert_eq!(f.store.takes.load(SeqCst), 1);
    assert!(!f.cached(KEY).await);
    let tokens = [f.issue().await.token, f.issue().await.token];
    f.db.delete_sessions(&tokens).await.unwrap();
    for token in tokens {
        assert!(!f.cached(&token).await);
    }
    assert!(!f.cached(INDEX).await);
}
#[tokio::test]
async fn single_deletion_respects_rollback() {
    let f = Setup::new(true).await;
    let s = f.issue().await;
    run_with_transaction(&f.a, || async {
        f.db.delete_session(&s.token).await?;
        Err::<(), _>(Error::msg("abort"))
    })
    .await
    .unwrap_err();
    assert!(f.cached(&s.token).await);
    assert_eq!(f.a.count(WhereArgs::new("session", [])).await.unwrap(), 1)
}
#[tokio::test]
async fn delete_after_replacement_survives_even_if_preserved() {
    for preserve in [false, true] {
        let mut o = config();
        let holder = Arc::new(std::sync::OnceLock::<InternalAdapterImpl>::new());
        let shared = holder.clone();
        let created = Arc::new(Mutex::new(String::new()));
        let published = created.clone();
        o.database_hooks.session.delete.after = Some(AsyncCallback::from_async(move |_| {
            let db = shared.get().unwrap().clone();
            let published = published.clone();
            async move {
                let replacement = db.create_session("ada", Default::default()).await?;
                *published.lock().unwrap() = replacement.token;
                Ok(())
            }
        }));
        let f = Setup::options(o, true, preserve).await;
        let old = f.issue().await;
        let mut other = config();
        other.secondary_storage = Some(f.store.clone());
        other.session.store_session_in_database = Some(true);
        assert!(
            holder
                .set(InternalAdapterImpl::new(f.a.clone(), other))
                .is_ok()
        );
        f.db.delete_user_sessions("ada").await.unwrap();
        let token = created.lock().unwrap().clone();
        assert!(!f.cached(&old.token).await);
        assert!(f.db.find_session(&token).await.unwrap().is_some())
    }
}
#[tokio::test]
async fn account_before_delete_late_session_is_evicted() {
    let mut o = config();
    let holder = Arc::new(std::sync::OnceLock::<InternalAdapterImpl>::new());
    let shared = holder.clone();
    let token = Arc::new(Mutex::new(String::new()));
    let saved = token.clone();
    o.database_hooks.account.delete.before = Some(AsyncCallback::from_async(move |_| {
        let db = shared.get().unwrap().clone();
        let saved = saved.clone();
        async move {
            let late = db.create_session("ada", Default::default()).await?;
            *saved.lock().unwrap() = late.token;
            Ok(HookDecision::Continue)
        }
    }));
    let f = Setup::options(o, true, false).await;
    let mut other = config();
    other.secondary_storage = Some(f.store.clone());
    other.session.store_session_in_database = Some(true);
    assert!(
        holder
            .set(InternalAdapterImpl::new(f.a.clone(), other))
            .is_ok()
    );
    f.db.create_account(record! {"userId"=>"ada","accountId"=>"ada","providerId"=>"credential"})
        .await
        .unwrap();
    f.issue().await;
    f.db.delete_user("ada").await.unwrap();
    let token = token.lock().unwrap().clone();
    assert!(!token.is_empty());
    assert!(!f.cached(&token).await);
    assert!(f.db.find_session(&token).await.unwrap().is_none())
}
async fn during_before(preserve: bool, delete_user: bool, throws: bool) {
    let held = Arc::new(tokio::sync::Notify::new());
    let resume = Arc::new(tokio::sync::Notify::new());
    let (start, end) = (held.clone(), resume.clone());
    let mut o = config();
    o.database_hooks.session.delete.before = Some(AsyncCallback::from_async(move |_| {
        let (start, end) = (start.clone(), end.clone());
        async move {
            start.notify_one();
            end.notified().await;
            Ok(HookDecision::Continue)
        }
    }));
    if throws {
        o.database_hooks.session.delete.after = Some(fail_after())
    }
    let f = Setup::options(o, true, preserve).await;
    f.issue().await;
    let (deleted, late) = tokio::join!(
        async {
            if delete_user {
                f.db.delete_user("ada").await
            } else {
                f.db.delete_user_sessions("ada").await
            }
        },
        async {
            held.notified().await;
            let s = f.issue().await;
            resume.notify_one();
            s
        }
    );
    assert_eq!(deleted.is_err(), throws);
    assert!(!f.cached(&late.token).await);
    assert!(f.db.find_session(&late.token).await.unwrap().is_none())
}
#[tokio::test]
async fn revoke_concurrent_before_session() {
    during_before(false, false, false).await
}
#[tokio::test]
async fn revoke_concurrent_before_preserving() {
    during_before(true, false, false).await
}
#[tokio::test]
async fn user_delete_despite_session_after_error() {
    during_before(false, true, true).await
}
#[tokio::test]
async fn failing_verification_after_does_not_skip_revocation() {
    for both in [true, false] {
        let mut o = config();
        o.database_hooks.verification.delete.after = Some(fail_after());
        let f = Setup::options(o, both, false).await;
        let s = f.issue().await;
        f.store_value().await;
        let result = run_with_transaction(&f.a, || async {
            f.db.consume_verification_value("key").await?;
            f.db.delete_user_sessions("ada").await
        })
        .await;
        assert_eq!(result.is_err(), both);
        assert!(!f.cached(&s.token).await)
    }
}
#[tokio::test]
async fn missing_user_read_failure_propagates() {
    let f = Setup::new(false).await;
    let s = f.issue().await;
    let mut raw = f.read(&s.token).await;
    raw["user"] = Value::Null;
    f.write(&s.token, raw).await;
    let mut o = config();
    o.secondary_storage = Some(f.store.clone());
    let sqlite = SqliteAdapter::in_memory().unwrap();
    let db = InternalAdapterImpl::new(sqlite.adapter(o.clone()).unwrap(), o);
    assert!(db.find_sessions(&[s.token], true).await.is_err())
}
#[tokio::test]
async fn preserved_revocation_cannot_be_extended() {
    let f = Setup::options(config(), true, true).await;
    let s = f.issue().await;
    f.db.delete_session(&s.token).await.unwrap();
    assert!(
        f.db.update_session(
            &s.token,
            record! {"expiresAt"=>Utc::now()+Duration::days(7)}
        )
        .await
        .unwrap()
        .is_none()
    );
    assert!(f.db.find_session(&s.token).await.unwrap().is_none());
    let s = f.issue().await;
    f.store.delete(&s.token).await.unwrap();
    f.db.update_session(
        &s.token,
        record! {"expiresAt"=>Utc::now()+Duration::days(7)},
    )
    .await
    .unwrap();
    assert!(!f.cached(&s.token).await);
}
#[tokio::test]
async fn authoritative_list_survives_eviction_and_filters_expired_and_hidden_fields() {
    let mut o = config();
    o.session.model.additional_fields.insert(
        "secret".into(),
        better_auth_core::db::DBFieldAttribute::string()
            .returned(false)
            .default_value("hidden"),
    );
    let f = Setup::options(o, true, false).await;
    let session = f.issue().await;
    let expired = f.issue().await;
    f.db.update_session(
        &expired.token,
        record! {"expiresAt"=>Utc::now()-Duration::seconds(1)},
    )
    .await
    .unwrap();
    f.store.delete(&session.token).await.unwrap();
    f.store.delete(INDEX).await.unwrap();
    let rows = f.db.list_sessions("ada", false).await.unwrap();
    assert_eq!(rows.len(), 1);
    assert_eq!(rows[0].token, session.token);
    assert!(
        !better_auth_core::db::to_record(&rows[0])
            .unwrap()
            .contains_key("secret")
    );
}
#[tokio::test]
async fn revoke_inside_transaction_checks_rows_before_cache_flush() {
    use better_auth_adapters::revoke_unproven_account_access::revoke_unproven_account_access;
    for (both, preserve) in [(false, false), (true, true), (true, false)] {
        let f = Setup::options(config(), both, preserve).await;
        let s = f.issue().await;
        let u = run_with_transaction(&f.a, || async {
            let u = revoke_unproven_account_access(&f.db, "ada").await?;
            assert!(f.cached(&s.token).await);
            Ok(u)
        })
        .await
        .unwrap()
        .unwrap();
        assert!(u.email_verified);
        assert!(!f.cached(&s.token).await);
    }
    let mut o = config();
    o.database_hooks.session.delete.before = Some(before_veto());
    let f = Setup::options(o, true, true).await;
    f.issue().await;
    assert!(
        run_with_transaction(&f.a, || revoke_unproven_account_access(&f.db, "ada"))
            .await
            .is_err()
    );
}
#[tokio::test]
async fn deleting_missing_user_cleans_orphans_without_user_hooks() {
    let mut o = config();
    o.database_hooks.user.delete.before = Some(before_veto());
    o.database_hooks.user.delete.after = Some(fail_after());
    let f = Setup::options(o, true, false).await;
    let s = f.issue().await;
    f.db.create_account(record! {"userId"=>"ada","accountId"=>"1","providerId"=>"provider"})
        .await
        .unwrap();
    f.a.delete(WhereArgs::new("user", by("ada"))).await.unwrap();
    f.db.delete_user("ada").await.unwrap();
    assert!(!f.cached(&s.token).await);
    assert!(!f.cached(INDEX).await);
    assert!(f.db.find_accounts("ada").await.unwrap().is_empty());
    assert_eq!(f.a.count(WhereArgs::new("session", [])).await.unwrap(), 0);
}
#[tokio::test]
async fn verification_veto_only_preserves_database_copy() {
    let mut o = config();
    o.database_hooks.verification.delete.before = Some(before_veto());
    let f = Setup::options(o, true, false).await;
    f.store_value().await;
    f.db.delete_verification_by_identifier("key").await.unwrap();
    assert!(!f.cached(KEY).await);
    assert!(f.value().await.is_some());
}
