use crate::common::*;
use better_auth_adapters::{
    revoke_unproven_account_access::*, verification::*, verification_token_storage::TokenStorage, *,
};
use better_auth_core::{
    context::run_with_transaction, db::adapter::*, db::*, error::Error, record, types::*,
};
use better_auth_crypto::SecretKey;
use chrono::{Duration, Utc};
use futures::future::join_all;
use std::sync::{
    Arc,
    atomic::{AtomicUsize, Ordering},
};

fn veto() -> AsyncCallback<HookData, HookDecision> {
    AsyncCallback::from_async(|_| async { Ok(HookDecision::Cancel) })
}
fn counter(n: &Arc<AtomicUsize>) -> AsyncCallback<HookData> {
    let n = n.clone();
    AsyncCallback::from_async(move |input: HookData| {
        assert!(input.context.is_none());
        n.fetch_add(1, Ordering::SeqCst);
        async { Ok(()) }
    })
}
fn identity() -> DbRecord {
    record! {"email"=>"ADA@EXAMPLE.COM","name"=>"Ada"}
}
fn account() -> DbRecord {
    record! {"providerId"=>"google","accountId"=>"42","userId"=>"ada"}
}
async fn sqlite(o: BetterAuthOptions) -> InternalAdapterImpl {
    let s = SqliteAdapter::in_memory().unwrap();
    s.migrate(&o).await.unwrap();
    InternalAdapterImpl::new(s.adapter(o.clone()).unwrap(), o)
}
#[tokio::test]
async fn custom_model_names() {
    let mut o = config();
    o.user.model.model_name = Some("member".into());
    o.account.model.model_name = Some("identity".into());
    o.session.model.model_name = Some("login".into());
    let db = sqlite(o).await;
    let created = db.create_oauth_user(identity(), account()).await.unwrap();
    let s = db
        .create_session(&created.user.id, Default::default())
        .await
        .unwrap();
    assert_eq!(
        db.find_session(&s.token).await.unwrap().unwrap().user.email,
        "ada@example.com"
    );
}
#[tokio::test]
async fn custom_fields_and_user_id() {
    let mut o = config();
    o.session
        .model
        .fields
        .insert("userId".into(), "owner".into());
    o.user.model.fields.insert("email".into(), "address".into());
    let db = sqlite(o).await;
    user(&db).await;
    let s = db.create_session("ada", Default::default()).await.unwrap();
    assert_eq!(
        db.find_session(&s.token).await.unwrap().unwrap().user.id,
        "ada"
    );
}
#[tokio::test]
async fn hooks_merge_and_receive_no_context() {
    let mut o = config();
    let n = Arc::new(AtomicUsize::new(0));
    o.database_hooks.user.create.before =
        Some(AsyncCallback::from_async(|h: HookData| async move {
            assert!(h.context.is_none());
            Ok(HookDecision::Replace(record! {"image"=>"test-image"}))
        }));
    o.database_hooks.user.create.after = Some(counter(&n));
    let db = internal(o);
    assert_eq!(user(&db).await.image.as_deref(), Some("test-image"));
    assert_eq!(n.load(Ordering::SeqCst), 1)
}
#[tokio::test]
async fn after_create_sees_persisted_row() {
    let mut o = config();
    let a = memory(o.clone());
    let reader = a.clone();
    o.database_hooks.user.create.after = Some(AsyncCallback::from_async(move |h: HookData| {
        let r = reader.clone();
        async move {
            assert_eq!(
                r.count(WhereArgs::new(
                    "user",
                    [Where::eq("id", h.data["id"].clone())]
                ))
                .await?,
                1
            );
            Ok(())
        }
    }));
    let db = InternalAdapterImpl::new(a, o);
    user(&db).await;
}
#[tokio::test]
async fn forced_uuid() {
    let mut o = config();
    o.advanced.database.generate_id = Some(GenerateId::Uuid);
    let db = sqlite(o).await;
    let id = uuid::Uuid::new_v4().to_string();
    let mut data = identity();
    data.insert("id".into(), id.clone().into());
    assert_eq!(db.create_user(data, source()).await.unwrap().id, id);
}
#[tokio::test]
async fn custom_oauth_ids() {
    let mut o = config();
    o.advanced.database.generate_id = Some(GenerateId::Custom(Callback(Arc::new(|p| {
        Some(format!("custom-{}", p.model))
    }))));
    let db = internal(o);
    let a = db.create_oauth_user(identity(), account()).await.unwrap();
    assert_eq!(a.user.id, "custom-user");
    assert_eq!(a.account.id, "custom-account");
    assert_eq!(a.account.user_id, a.user.id)
}
#[tokio::test]
async fn oauth_veto() {
    let mut o = config();
    o.database_hooks.user.create.before = Some(veto());
    let db = internal(o);
    assert!(db.create_oauth_user(identity(), account()).await.is_err());
    assert!(db.find_accounts("ada").await.unwrap().is_empty())
}
#[tokio::test]
async fn oauth_rollback_after_account_veto() {
    let mut o = config();
    o.database_hooks.account.create.before = Some(veto());
    let db = sqlite(o).await;
    assert!(db.create_oauth_user(identity(), account()).await.is_err());
    assert_eq!(db.count_total_users(vec![]).await.unwrap(), 0)
}
#[tokio::test]
async fn validation_without_endpoint() {
    let mut o = config();
    o.user.validate_user_info = Some(AsyncCallback::from_async(|_| async { Ok(None) }));
    let db = internal(o);
    let err = db.create_user(identity(), source()).await.unwrap_err();
    assert_eq!(
        err.as_api_error().unwrap().code(),
        Some("validation_context_missing")
    );
}
#[tokio::test]
async fn missing_oauth_source() {
    let mut o = config();
    o.user.validate_user_info = Some(AsyncCallback::from_async(|_| async { Ok(None) }));
    let db = internal(o);
    let mut src = source();
    src.method = ValidateUserInfoMethod::OAuth;
    assert!(
        db.create_user(identity(), src)
            .await
            .unwrap_err()
            .to_string()
            .contains("source")
    );
}
#[tokio::test]
async fn user_session_delete_hooks() {
    let mut o = config();
    let n = Arc::new(AtomicUsize::new(0));
    for hooks in [
        &mut o.database_hooks.user.delete,
        &mut o.database_hooks.session.delete,
    ] {
        let calls = n.clone();
        hooks.before = Some(AsyncCallback::from_async(move |_: HookData| {
            calls.fetch_add(1, Ordering::SeqCst);
            async { Ok(HookDecision::Continue) }
        }));
        hooks.after = Some(counter(&n));
    }
    let db = sqlite(o).await;
    user(&db).await;
    db.create_session("ada", Default::default()).await.unwrap();
    db.delete_user("ada").await.unwrap();
    assert_eq!(n.load(Ordering::SeqCst), 4)
}
#[tokio::test]
async fn user_delete_veto() {
    let mut o = config();
    let n = Arc::new(AtomicUsize::new(0));
    o.database_hooks.user.delete.before = Some(veto());
    o.database_hooks.user.delete.after = Some(counter(&n));
    let db = internal(o);
    user(&db).await;
    db.delete_user("ada").await.unwrap();
    assert_eq!(n.load(Ordering::SeqCst), 0);
    assert!(db.find_user_by_id("ada").await.unwrap().is_some())
}
#[tokio::test]
async fn missing_user_update_has_no_after() {
    let mut o = config();
    let n = Arc::new(AtomicUsize::new(0));
    o.database_hooks.user.update.after = Some(counter(&n));
    let db = internal(o);
    for e in [
        db.update_user("x", identity()).await,
        db.update_user_by_email("x", identity()).await,
    ] {
        assert_eq!(
            e.unwrap_err().as_api_error().unwrap().code(),
            Some("USER_NOT_FOUND")
        )
    }
    assert_eq!(n.load(Ordering::SeqCst), 0)
}
#[tokio::test]
async fn delete_single_account() {
    let db = internal(config());
    user(&db).await;
    let a = db.create_account(account()).await.unwrap();
    db.delete_account("42").await.unwrap();
    assert!(db.find_account_by_key(&a.key()).await.unwrap().is_some());
    db.delete_account(&a.id).await.unwrap();
    assert!(db.find_accounts("ada").await.unwrap().is_empty())
}
async fn ambiguous(joins: bool) {
    let mut o = config();
    o.advanced.database.joins = Some(joins);
    let db = internal(o);
    user(&db).await;
    let a = db.create_account(account()).await.unwrap();
    db.create_account(account()).await.unwrap();
    assert!(
        db.find_account_by_key(&a.key())
            .await
            .unwrap_err()
            .to_string()
            .contains("google")
    );
    assert!(db.find_account_owner_by_key(&a.key()).await.is_err());
}
#[tokio::test]
async fn rejects_duplicates_joins() {
    ambiguous(true).await
}
#[tokio::test]
async fn rejects_duplicates_no_joins() {
    ambiguous(false).await
}
#[tokio::test]
async fn exact_account_owner() {
    let db = internal(config());
    user(&db).await;
    let a = db.create_account(account()).await.unwrap();
    assert!(
        matches!(db.find_account_owner_by_key(&a.key()).await.unwrap(),Some(AccountOwner::Owned{user,..}) if user.id=="ada")
    );
    let mut key = a.key();
    key.provider_id = "github".into();
    assert!(db.find_account_owner_by_key(&key).await.unwrap().is_none())
}
#[tokio::test]
async fn orphan_account() {
    let db = internal(config());
    let a = db.create_account(account()).await.unwrap();
    assert!(matches!(
        db.find_account_owner_by_key(&a.key()).await.unwrap(),
        Some(AccountOwner::Orphaned { .. })
    ))
}
#[tokio::test]
async fn credential_identity_survives_email_change() {
    let db = internal(config());
    user(&db).await;
    let a=db.create_account(record!{"userId"=>"ada","providerId"=>"credential","accountId"=>"ada","password"=>"old"}).await.unwrap();
    db.update_user("ada", record! {"email"=>"NEW@EXAMPLE.COM"})
        .await
        .unwrap();
    db.update_password("ada", "new").await.unwrap();
    let b = db.find_credential_account("ada").await.unwrap().unwrap();
    assert_eq!(a.id, b.id);
    assert_eq!(b.password.as_deref(), Some("new"));
    assert_eq!(
        db.find_user_by_email("new@example.com", true)
            .await
            .unwrap()
            .unwrap()
            .accounts
            .len(),
        1
    )
}
#[tokio::test]
async fn delete_multiple_accounts() {
    let db = internal(config());
    user(&db).await;
    for _ in 0..3 {
        db.create_account(account()).await.unwrap();
    }
    db.delete_accounts("ada").await.unwrap();
    assert!(db.find_accounts("ada").await.unwrap().is_empty())
}
#[tokio::test]
async fn promotion_strips_unproven_access() {
    let db = sqlite(config()).await;
    user(&db).await;
    db.create_account(account()).await.unwrap();
    db.create_session("ada", Default::default()).await.unwrap();
    assert!(
        revoke_unproven_account_access(&db, "ada")
            .await
            .unwrap()
            .unwrap()
            .email_verified
    );
    assert!(db.find_accounts("ada").await.unwrap().is_empty());
    assert!(db.list_sessions("ada", false).await.unwrap().is_empty());
    db.create_account(account()).await.unwrap();
    revoke_unproven_account_access(&db, "ada").await.unwrap();
    assert_eq!(db.find_accounts("ada").await.unwrap().len(), 1)
}
async fn put(db: &InternalAdapterImpl, id: &str, v: &str) -> Verification {
    db.create_verification_value(verification(id, v))
        .await
        .unwrap()
        .unwrap()
}
fn expired(id: &str) -> DbRecord {
    let mut data = verification(id, "x");
    data.insert(
        "expiresAt".into(),
        (Utc::now() - Duration::minutes(1)).into(),
    );
    data
}
#[tokio::test]
async fn cleanup_throttles_but_removes_repeat_expired() {
    let o = config();
    let a = memory(o.clone());
    let db = InternalAdapterImpl::new(a.clone(), o);
    db.find_verification_value("missing").await.unwrap();
    for k in ["a", "b"] {
        db.create_verification_value(expired(k)).await.unwrap();
    }
    assert!(db.find_verification_value("a").await.unwrap().is_some());
    assert!(db.find_verification_value("a").await.unwrap().is_none());
    assert_eq!(
        a.count(WhereArgs::new("verification", [])).await.unwrap(),
        1
    )
}
#[tokio::test]
async fn find_sweeps_expired() {
    let db = internal(config());
    db.create_verification_value(expired("old")).await.unwrap();
    db.find_verification_value("else").await.unwrap();
    assert!(db.find_verification_value("old").await.unwrap().is_none())
}
#[tokio::test]
async fn cleanup_calls_delete_hooks() {
    let n = Arc::new(AtomicUsize::new(0));
    let mut o = config();
    o.database_hooks.verification.delete.after = Some(counter(&n));
    let db = internal(o);
    db.create_verification_value(expired("old")).await.unwrap();
    db.find_verification_value("old").await.unwrap();
    assert_eq!(n.load(Ordering::SeqCst), 1)
}
#[tokio::test]
async fn delete_calls_hook_only_once() {
    let n = Arc::new(AtomicUsize::new(0));
    let mut o = config();
    o.database_hooks.verification.delete.after = Some(counter(&n));
    let db = internal(o);
    put(&db, "key", "v").await;
    for _ in 0..2 {
        db.delete_verification_by_identifier("key").await.unwrap()
    }
    assert_eq!(n.load(Ordering::SeqCst), 1)
}
fn hashed() -> BetterAuthOptions {
    let mut o = config();
    o.verification.store_identifier = Some(StoreIdentifierOption::Hashed.into());
    o
}
#[tokio::test]
async fn hashed_identifier_and_consume() {
    let db = sqlite(hashed()).await;
    let v = put(&db, "reset:key", "v").await;
    assert_eq!(v.identifier.len(), 43);
    assert_ne!(v.identifier, "reset:key");
    assert_eq!(
        db.find_verification_value("reset:key")
            .await
            .unwrap()
            .unwrap()
            .id,
        v.id
    );
    assert_eq!(
        db.consume_verification_value("reset:key")
            .await
            .unwrap()
            .unwrap()
            .id,
        v.id
    )
}
#[tokio::test]
async fn override_prefix() {
    let mut o = hashed();
    o.verification
        .store_identifier
        .as_mut()
        .unwrap()
        .overrides
        .insert("plain:".into(), StoreIdentifierOption::Plain);
    let db = internal(o);
    assert_eq!(put(&db, "plain:abc", "v").await.identifier, "plain:abc");
    assert_ne!(put(&db, "other", "v").await.identifier, "other")
}
#[tokio::test]
async fn legacy_plain_fallback() {
    let store = MemoryDb::default();
    let old = InternalAdapterImpl::new(store.adapter(config()).unwrap(), config());
    put(&old, "key", "value").await;
    let db = InternalAdapterImpl::new(store.adapter(hashed()).unwrap(), hashed());
    assert_eq!(
        db.find_verification_value("key")
            .await
            .unwrap()
            .unwrap()
            .value,
        "value"
    );
    assert!(
        db.consume_verification_value("key")
            .await
            .unwrap()
            .is_some()
    )
}
#[tokio::test]
async fn encrypted_values_at_rest() {
    let o = config();
    let a = memory(o.clone());
    let db = InternalAdapterImpl::new(a.clone(), o).with_token_storage(TokenStorage::Encrypted(
        Arc::new(SecretKey::Single("test secret".into())),
    ));
    put(&db, "key", "secret").await;
    let stored = a
        .find_one(FindOneArgs::new("verification", []))
        .await
        .unwrap()
        .unwrap();
    assert_ne!(stored["value"], "secret".into());
    assert_eq!(
        db.consume_verification_value("key")
            .await
            .unwrap()
            .unwrap()
            .value,
        "secret"
    )
}
#[tokio::test]
async fn only_first_consume() {
    let db = internal(config());
    put(&db, "key", "value").await;
    assert!(
        db.consume_verification_value("key")
            .await
            .unwrap()
            .is_some()
    );
    assert!(
        db.consume_verification_value("key")
            .await
            .unwrap()
            .is_none()
    )
}
#[tokio::test]
async fn concurrent_consume_after_once() {
    let n = Arc::new(AtomicUsize::new(0));
    let mut o = config();
    o.database_hooks.verification.delete.after = Some(counter(&n));
    let db = sqlite(o).await;
    put(&db, "key", "value").await;
    let hits = join_all((0..20).map(|_| db.consume_verification_value("key"))).await;
    assert_eq!(hits.into_iter().filter_map(|x| x.unwrap()).count(), 1);
    assert_eq!(n.load(Ordering::SeqCst), 1)
}
#[tokio::test]
async fn unknown_consume() {
    assert!(
        internal(config())
            .consume_verification_value("missing")
            .await
            .unwrap()
            .is_none()
    )
}
#[tokio::test]
async fn expired_consume() {
    let db = internal(config());
    db.create_verification_value(expired("old")).await.unwrap();
    assert!(
        db.consume_verification_value("old")
            .await
            .unwrap()
            .is_none()
    );
    assert!(db.find_verification_value("old").await.unwrap().is_none())
}
#[tokio::test]
async fn delete_veto_blocks_consume() {
    let mut o = config();
    o.database_hooks.verification.delete.before = Some(veto());
    let db = internal(o);
    put(&db, "key", "value").await;
    assert!(
        db.consume_verification_value("key")
            .await
            .unwrap()
            .is_none()
    );
    assert!(db.find_verification_value("key").await.unwrap().is_some())
}
#[tokio::test]
async fn consumes_latest_invalidating_older() {
    for db in [internal(config()), sqlite(config()).await] {
        let mut old = verification("key", "old");
        old.insert(
            "createdAt".into(),
            (Utc::now() - Duration::minutes(2)).into(),
        );
        db.create_verification_value(old).await.unwrap();
        put(&db, "key", "new").await;
        assert_eq!(
            db.consume_verification_value("key")
                .await
                .unwrap()
                .unwrap()
                .value,
            "new"
        );
        assert!(db.find_verification_value("key").await.unwrap().is_none())
    }
}
#[tokio::test]
async fn restore_keeps_newer() {
    let db = internal(config());
    put(&db, "key", "new").await;
    assert_eq!(
        restore_verification(&db, verification("key", "old"))
            .await
            .unwrap()
            .unwrap()
            .value,
        "new"
    )
}
async fn reserve(db: &InternalAdapterImpl, k: &str) -> bool {
    db.reserve_verification_value(k, "claim", Utc::now() + Duration::minutes(2))
        .await
        .unwrap()
}
async fn reserve_race(db: InternalAdapterImpl) {
    let results = join_all((0..12).map(|_| reserve(&db, "key"))).await;
    assert_eq!(results.into_iter().filter(|v| *v).count(), 1);
    assert_eq!(
        db.find_verification_value("key")
            .await
            .unwrap()
            .unwrap()
            .value,
        "claim"
    );
    assert!(!reserve(&db, "key").await);
    assert!(reserve(&db, "other").await)
}
#[tokio::test]
async fn memory_reservations() {
    reserve_race(internal(config())).await
}
#[tokio::test]
async fn sqlite_reservations() {
    reserve_race(sqlite(config()).await).await
}
#[tokio::test]
async fn uuid_reservations() {
    let mut o = config();
    o.advanced.database.generate_id = Some(GenerateId::Uuid);
    reserve_race(sqlite(o).await).await
}
#[tokio::test]
async fn serial_reservation() {
    let mut o = config();
    o.advanced.database.generate_id = Some(GenerateId::Serial);
    assert!(reserve(&sqlite(o).await, "k").await)
}
#[tokio::test]
async fn uuid_derived_id() {
    let mut o = config();
    o.advanced.database.generate_id = Some(GenerateId::Uuid);
    let db = sqlite(o).await;
    let first = create_or_find_verification(&db, verification("k", "first"))
        .await
        .unwrap()
        .unwrap();
    assert_eq!(
        uuid::Uuid::parse_str(&first.id).unwrap().get_version_num(),
        5
    );
    assert_eq!(
        create_or_find_verification(&db, verification("k", "second"))
            .await
            .unwrap()
            .unwrap()
            .value,
        "first"
    )
}
#[tokio::test]
async fn custom_verification_id() {
    let mut o = config();
    o.advanced.database.generate_id = Some(GenerateId::Custom(Callback(Arc::new(|_| {
        Some("custom-id".into())
    }))));
    let db = internal(o);
    assert_eq!(
        create_or_find_verification(&db, verification("k", "v"))
            .await
            .unwrap()
            .unwrap()
            .id,
        "custom-id"
    )
}
#[tokio::test]
async fn derived_id_fits_varchar36() {
    let db = internal(config());
    let v = create_or_find_verification(&db, verification("key", "first"))
        .await
        .unwrap()
        .unwrap();
    assert_eq!(v.id.len(), 32);
    assert_eq!(
        create_or_find_verification(&db, verification("key", "second"))
            .await
            .unwrap()
            .unwrap()
            .value,
        "first"
    )
}
#[tokio::test]
async fn create_veto_skips_persistence_and_after() {
    let n = Arc::new(AtomicUsize::new(0));
    let mut o = config();
    o.database_hooks.verification.create.before = Some(veto());
    o.database_hooks.verification.create.after = Some(counter(&n));
    let db = internal(o);
    for id in [
        "magic-link:key",
        "reset-password:key",
        "delete-account:key",
        "one-time-token:key",
        "siwe:key",
        "2fa-challenge",
        "2fa-attempts-key",
        "2fa-otp",
        "trust-device",
        "rotated-trust",
    ] {
        assert!(
            db.create_verification_value(verification(id, "v"))
                .await
                .unwrap()
                .is_none()
        );
        assert!(db.find_verification_value(id).await.unwrap().is_none())
    }
    assert_eq!(n.load(Ordering::SeqCst), 0)
}
#[tokio::test]
async fn empty_token_is_not_veto() {
    let db = internal(config());
    assert_eq!(put(&db, "one-time-token:k", "").await.value, "")
}
#[tokio::test]
async fn verification_update_veto_all_stores() {
    for mode in 0..3 {
        let mut o = config();
        if mode != 0 {
            o.secondary_storage = Some(Arc::new(MemorySecondaryStorage::new()))
        }
        o.verification.store_in_database = Some(mode == 2);
        o.database_hooks.verification.update.before = Some(veto());
        let db = internal(o);
        put(&db, "key", "old").await;
        assert!(
            db.update_verification_by_identifier("key", record! {"value"=>"new"})
                .await
                .unwrap()
                .is_none()
        );
        assert_eq!(
            db.find_verification_value("key")
                .await
                .unwrap()
                .unwrap()
                .value,
            "old"
        )
    }
}
#[tokio::test]
async fn transaction_rollback_discards_after() {
    let n = Arc::new(AtomicUsize::new(0));
    let mut o = config();
    o.database_hooks.verification.create.after = Some(counter(&n));
    let a: Arc<dyn DbAdapter> = memory(o.clone());
    let db = InternalAdapterImpl::new(a.clone(), o);
    run_with_transaction(&a, || async {
        put(&db, "key", "v").await;
        Err::<(), _>(Error::msg("rollback"))
    })
    .await
    .unwrap_err();
    assert_eq!(n.load(Ordering::SeqCst), 0);
    assert!(db.find_verification_value("key").await.unwrap().is_none())
}

#[tokio::test]
async fn endpoint_validation_forces_create_user_action() {
    use better_auth_core::context::{AuthEndpointContext, run_with_endpoint_context};
    let mut o = config();
    o.user.validate_user_info = Some(AsyncCallback::from_async(
        |p: ValidateUserInfoParams| async move {
            assert_eq!(p.action, ValidateUserInfoAction::CreateUser);
            assert_eq!(p.user["email"], "ada@example.com".into());
            assert_eq!(p.source.method, ValidateUserInfoMethod::EmailPassword);
            Ok(None)
        },
    ));
    o.database_hooks.user.create.before =
        Some(AsyncCallback::from_async(|h: HookData| async move {
            assert!(h.context.is_some());
            Ok(HookDecision::Continue)
        }));
    let a = memory(o.clone());
    let ctx = AuthContext::new(Arc::new(o.clone()), a.clone()).unwrap();
    let db = InternalAdapterImpl::new(a, o);
    let endpoint = Arc::new(AuthEndpointContext::new(Arc::new(ctx)));
    run_with_endpoint_context(endpoint, db.create_user(identity(), source()))
        .await
        .unwrap();
}
#[tokio::test]
async fn cleanup_does_not_promote_after_veto() {
    let mut o = config();
    o.database_hooks.account.delete.before = Some(veto());
    let db = internal(o);
    user(&db).await;
    db.create_account(account()).await.unwrap();
    assert!(revoke_unproven_account_access(&db, "ada").await.is_err());
    assert!(
        !db.find_user_by_id("ada")
            .await
            .unwrap()
            .unwrap()
            .email_verified
    )
}
#[tokio::test]
async fn serial_duplicate_reservations() {
    let mut o = config();
    o.advanced.database.generate_id = Some(GenerateId::Serial);
    reserve_race(sqlite(o).await).await
}
#[tokio::test]
async fn custom_identifier_hasher() {
    let mut o = config();
    o.verification.store_identifier = Some(
        StoreIdentifierOption::Custom(AsyncCallback::from_async(|key: String| async move {
            Ok(format!("custom-{key}"))
        }))
        .into(),
    );
    let db = internal(o);
    assert_eq!(put(&db, "key", "value").await.identifier, "custom-key");
    assert_eq!(
        db.consume_verification_value("key")
            .await
            .unwrap()
            .unwrap()
            .value,
        "value"
    )
}
#[tokio::test]
async fn consume_keeps_concurrent_reissue() {
    let mut o = config();
    let held = Arc::new(tokio::sync::Notify::new());
    let resume = Arc::new(tokio::sync::Notify::new());
    let (start, end) = (held.clone(), resume.clone());
    o.database_hooks.verification.delete.before = Some(AsyncCallback::from_async(move |_| {
        let (start, end) = (start.clone(), end.clone());
        async move {
            start.notify_one();
            end.notified().await;
            Ok(HookDecision::Continue)
        }
    }));
    let db = internal(o);
    put(&db, "k", "first").await;
    let (taken, ()) = tokio::join!(db.consume_verification_value("k"), async {
        held.notified().await;
        put(&db, "k", "next").await;
        resume.notify_one();
    });
    assert_eq!(taken.unwrap().unwrap().value, "first");
    assert_eq!(
        db.find_verification_value("k")
            .await
            .unwrap()
            .unwrap()
            .value,
        "next"
    )
}
#[tokio::test]
async fn worker_does_not_wait_on_stalled_request() {
    let mut o = config();
    let n = Arc::new(AtomicUsize::new(0));
    o.database_hooks.verification.delete.before = Some(AsyncCallback::from_async(move |_| {
        let first = n.fetch_add(1, Ordering::SeqCst) == 0;
        async move {
            if first {
                futures::future::pending::<()>().await
            }
            Ok(HookDecision::Continue)
        }
    }));
    let db = internal(o).with_runtime_probe(&better_auth_core::env::RuntimeProbe {
        user_agent: Some("Cloudflare-Workers"),
        ..Default::default()
    });
    let mut old = verification("k", "old");
    old.insert(
        "createdAt".into(),
        (Utc::now() - Duration::seconds(1)).into(),
    );
    db.create_verification_value(old).await.unwrap();
    put(&db, "k", "new").await;
    let first = db.consume_verification_value("k");
    tokio::pin!(first);
    assert!(futures::poll!(first.as_mut()).is_pending());
    let second = tokio::time::timeout(
        std::time::Duration::from_secs(1),
        db.consume_verification_value("k"),
    )
    .await
    .unwrap()
    .unwrap()
    .unwrap();
    assert_eq!(second.value, "new");
    assert!(db.consume_verification_value("k").await.unwrap().is_none())
}
#[tokio::test]
async fn user_removed_between_read_and_delete() {
    let mut o = config();
    o.database_hooks.user.delete.before =
        Some(AsyncCallback::from_async(|h: HookData| async move {
            let tx = better_auth_core::context::current_transaction_context().unwrap();
            tx.adapter()
                .delete(WhereArgs::new(
                    "user",
                    [Where::eq("id", h.data["id"].clone())],
                ))
                .await?;
            Ok(HookDecision::Continue)
        }));
    let db = sqlite(o).await;
    user(&db).await;
    db.delete_user("ada").await.unwrap();
    assert!(db.find_user_by_id("ada").await.unwrap().is_none())
}
#[tokio::test]
async fn sqlite_verification_inside_and_outside_transaction_do_not_deadlock() {
    for reserve_serial in [false, true] {
        let mut o = config();
        if reserve_serial {
            o.advanced.database.generate_id = Some(GenerateId::Serial);
        }
        let s = SqliteAdapter::in_memory().unwrap();
        s.migrate(&o).await.unwrap();
        let a: Arc<dyn DbAdapter> = s.adapter(o.clone()).unwrap();
        let db = InternalAdapterImpl::new(a.clone(), o);
        if !reserve_serial {
            put(&db, "same", "issued").await;
        }
        let operation = || async {
            if reserve_serial {
                reserve(&db, "same").await
            } else {
                db.consume_verification_value("same")
                    .await
                    .unwrap()
                    .is_some()
            }
        };
        let held = tokio::sync::Notify::new();
        let waiting = tokio::sync::Notify::new();
        let inside = run_with_transaction(&a, || async {
            held.notify_one();
            waiting.notified().await;
            Ok(operation().await)
        });
        let outside = async {
            held.notified().await;
            let attempt = operation();
            tokio::pin!(attempt);
            // The outer contender has acquired the identifier lock and is
            // waiting for the transaction gate before we resume the owner.
            assert!(futures::poll!(attempt.as_mut()).is_pending());
            waiting.notify_one();
            attempt.await
        };
        let (first, second) = tokio::time::timeout(std::time::Duration::from_secs(5), async {
            tokio::join!(inside, outside)
        })
        .await
        .unwrap();
        assert!(first.unwrap());
        assert!(!second);
    }
}
#[tokio::test]
async fn restore_reuses_consumed_hash() {
    let db = internal(config()).with_token_storage(TokenStorage::Hashed);
    put(&db, "key", "secret").await;
    let taken = db.consume_verification_value("key").await.unwrap().unwrap();
    let restored = restore_verification(&db, to_record(&taken).unwrap())
        .await
        .unwrap()
        .unwrap();
    assert_eq!(restored.value, taken.value);
    assert_eq!(
        restored.value,
        TokenStorage::Hashed.store("secret").unwrap()
    );
}
#[tokio::test]
async fn rejects_collation_equivalent_email_from_driver() {
    let o = config();
    let s = SqliteAdapter::in_memory().unwrap();
    s.migrate(&o).await.unwrap();
    let mut cfg = AdapterFactoryConfig::new("sqlite");
    cfg.custom_transform_output = Some(Callback(Arc::new(|arg| {
        if arg.field == "email" {
            Some("ad\u{e1}@example.com".into())
        } else {
            arg.data
        }
    })));
    let db = InternalAdapterImpl::new(s.factory(Arc::new(o.clone()), cfg).unwrap(), o);
    user(&db).await;
    assert!(
        db.find_user_by_email("ADA@example.com", true)
            .await
            .unwrap()
            .is_none()
    );
}
#[tokio::test]
async fn chained_updates_receive_original_input() {
    let mut first = DatabaseHooks::default();
    first.user.update.before = Some(AsyncCallback::from_async(|_| async {
        Ok(HookDecision::Replace(record! {"name"=>"patched"}))
    }));
    let mut second = DatabaseHooks::default();
    second.user.update.before = Some(AsyncCallback::from_async(|data: HookData| async move {
        assert_eq!(data.data["name"], "original".into());
        Ok(HookDecision::Replace(record! {"image"=>"image"}))
    }));
    let db = internal(config()).with_hooks(vec![first, second]);
    user(&db).await;
    let u = db
        .update_user("ada", record! {"name"=>"original"})
        .await
        .unwrap();
    assert_eq!(u.name, "patched");
    assert_eq!(u.image.as_deref(), Some("image"));
}
#[tokio::test]
async fn zero_lifetime_uses_week_and_reads_reuse_schema() {
    struct Probe(Arc<AtomicUsize>);
    impl Plugin for Probe {
        fn id(&self) -> &str {
            "schema-probe"
        }
        fn schema(&self) -> Option<BetterAuthPluginDBSchema> {
            self.0.fetch_add(1, Ordering::SeqCst);
            None
        }
    }
    let n = Arc::new(AtomicUsize::new(0));
    let mut o = config();
    o.session.expires_in = Some(0);
    o.plugins.push(Arc::new(Probe(n.clone())));
    let db = internal(o);
    user(&db).await;
    let s = db.create_session("ada", Default::default()).await.unwrap();
    assert_eq!(s.expires_at - s.created_at, Duration::days(7));
    let before = n.load(Ordering::SeqCst);
    for _ in 0..2 {
        assert!(db.find_session(&s.token).await.unwrap().is_some());
    }
    assert_eq!(n.load(Ordering::SeqCst), before);
}

#[tokio::test]
async fn restore_protects_plaintext_when_no_hash_was_supplied() {
    let db = internal(config()).with_token_storage(TokenStorage::Hashed);
    let restored = restore_verification(&db, verification("key", "secret"))
        .await
        .unwrap()
        .unwrap();
    assert_eq!(
        restored.value,
        TokenStorage::Hashed.store("secret").unwrap()
    );
}
#[tokio::test]
async fn session_batch_uses_one_token_predicate_and_one_owner_predicate() {
    let sqlite = SqliteAdapter::in_memory().unwrap();
    let o = config();
    sqlite.migrate(&o).await.unwrap();
    let calls = Arc::new(std::sync::Mutex::new(Vec::new()));
    let log = calls.clone();
    let mut cfg = AdapterFactoryConfig::new("sqlite");
    cfg.custom_transform_input = Some(Callback(Arc::new(move |arg| {
        if matches!(arg.action, AdapterAction::FindMany | AdapterAction::FindOne) {
            log.lock().unwrap().push((
                arg.model.to_owned(),
                arg.field.to_owned(),
                arg.data
                    .as_ref()
                    .and_then(DbValue::as_array)
                    .map(|values| values.len()),
            ));
        }
        arg.data
    })));
    let db = InternalAdapterImpl::new(sqlite.factory(Arc::new(o.clone()), cfg).unwrap(), o);
    user(&db).await;
    let mut tokens = vec![];
    for _ in 0..3 {
        tokens.push(
            db.create_session("ada", Default::default())
                .await
                .unwrap()
                .token,
        );
    }
    calls.lock().unwrap().clear();
    assert_eq!(db.find_sessions(&tokens, true).await.unwrap().len(), 3);
    assert_eq!(
        *calls.lock().unwrap(),
        vec![
            ("session".to_owned(), "token".to_owned(), Some(3)),
            ("user".to_owned(), "id".to_owned(), Some(1))
        ]
    );
}
