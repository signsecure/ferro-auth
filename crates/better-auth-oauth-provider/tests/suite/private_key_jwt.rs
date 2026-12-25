//! `private-key-jwt.test.ts`

use std::sync::{Arc, Mutex};

use ::http::HeaderMap;
use async_trait::async_trait;
use better_auth::test_utils::TestResponse;
use better_auth_adapters::memory::MemoryDb;
use better_auth_core::context::AuthEndpointContext;
use better_auth_core::db::DbRecord;
use better_auth_core::db::adapter::{
    AdapterOptions, CreateArgs, DbAdapter, FindManyArgs, FindOneArgs, IncrementArgs,
    TransactionCallback, UpdateArgs, WhereArgs,
};
use better_auth_core::error::{Error, Result};
use better_auth_core::types::{
    AdvancedOptions, BetterAuthOptions, Callback, DatabaseOption, GenerateId, TrustedOrigins,
};
use better_auth_oauth_provider::consume_client_assertion;
use better_auth_oauth_provider::types::{
    Client, ClientDiscovery, ClientMetadataResourceFetch, FetchedResource, OAuthOptions,
    OAuthProviderExtension, Provider, SharedContext,
};
use better_auth_oauth2::CLIENT_ASSERTION_TYPE;
use chrono::{DateTime, Utc};
use futures::future::join_all;
use serde_json::{Value, json};
use tokio::sync::{Notify, watch};

use super::common::http::{self, MockFetch};
use super::common::keys::{Key, assertion_claims};
use super::common::*;

const DISCOVERY: &str = "test-discovery";
const SIGNATURE: &str = "client assertion signature verification failed";

fn endpoint(path: &str) -> String {
    format!("{ISSUER}/oauth2/{path}")
}

fn now() -> i64 {
    Utc::now().timestamp()
}

/// Knows clients by their stored record and reads their keys.
struct Discovery {
    fetch: MockFetch,
    stale_if_error: Option<f64>,
    /// How often the transport was asked for.
    loads: watch::Sender<usize>,
    arrivals: Arrivals,
}

/// Lets assertions wait for each other before their keys are loaded. One that
/// arrives after a request for keys was sent does not join that request.
#[derive(Clone)]
struct Arrivals {
    count: watch::Sender<usize>,
    /// The count to wait for.
    expected: watch::Sender<usize>,
}

impl Arrivals {
    fn new() -> Self {
        Self {
            count: watch::Sender::new(0),
            expected: watch::Sender::new(0),
        }
    }

    fn expect(&self, more: usize) {
        self.expected.send_replace(*self.count.borrow() + more);
    }

    async fn arrive(&self) {
        self.count.send_modify(|count| *count += 1);
        let expected = *self.expected.borrow();
        let mut count = self.count.subscribe();
        count.wait_for(|count| *count >= expected).await.unwrap();
    }
}

#[async_trait]
impl ClientDiscovery for Discovery {
    fn id(&self) -> &str {
        DISCOVERY
    }

    fn matches(&self, client_id: &str) -> bool {
        client_id.starts_with("https://")
    }

    async fn resolve(
        &self,
        _ctx: &SharedContext,
        _provider: &Provider,
        _client_id: &str,
        existing: Option<Client>,
    ) -> Result<Option<Client>> {
        self.arrivals.arrive().await;
        Ok(existing)
    }

    fn metadata_resource_fetch(&self) -> Option<Arc<dyn ClientMetadataResourceFetch>> {
        self.loads.send_modify(|loads| *loads += 1);
        self.fetch.shared()
    }

    fn jwks_stale_if_error(&self) -> Option<f64> {
        self.stale_if_error
    }
}

/// The outcome of a client authentication: a status with the description of
/// the error, which is empty on success.
pub type Outcome = (u16, String);

/// A server with clients whose keys are published by themselves.
pub struct Discovered {
    pub server: Server,
    pub fetch: MockFetch,
    /// The key that is published from the start.
    pub key: Key,
    /// A key that is not published yet.
    pub next: Key,
    loads: watch::Sender<usize>,
    arrivals: Arrivals,
}

pub const CLIENT: &str = "https://client-0.example.com/client.json";

fn jwks_uri(client_id: &str) -> String {
    client_id.replace("client.json", "jwks.json")
}

impl Discovered {
    pub async fn new(stale_if_error: Option<f64>, options: OAuthOptions) -> Self {
        Self::with(stale_if_error, options, BetterAuthOptions::default()).await
    }

    pub async fn with(
        stale_if_error: Option<f64>,
        options: OAuthOptions,
        config: BetterAuthOptions,
    ) -> Self {
        let key = Key::with_kid("ES256", "old");
        let fetch = MockFetch::json(key.jwks());
        let (loads, arrivals) = (watch::Sender::new(0), Arrivals::new());
        let discovery = Discovery {
            fetch: fetch.clone(),
            stale_if_error,
            loads: loads.clone(),
            arrivals: arrivals.clone(),
        };
        let extension = OAuthProviderExtension {
            client_discovery: vec![Arc::new(discovery)],
            ..Default::default()
        };
        let options = OAuthOptions {
            scopes: Some(strings(&["read"])),
            extensions: vec![Arc::new(extension)],
            ..options
        };
        let server = Server::with(BetterAuthOptions {
            plugins: plugins(options),
            ..config
        })
        .await;
        let it = Self {
            server,
            fetch,
            key,
            next: Key::with_kid("ES256", "new"),
            loads,
            arrivals,
        };
        it.add_client(CLIENT).await;
        it
    }

    async fn default() -> Self {
        Self::new(None, options()).await
    }

    async fn add_client(&self, client_id: &str) {
        let client = json!({
            "clientId": client_id,
            "clientDiscoveryId": DISCOVERY,
            "name": "Discovered private_key_jwt client",
            "redirectUris": ["https://client.example.com/callback"],
            "tokenEndpointAuthMethod": "private_key_jwt",
            "applicationType": "web",
            "grantTypes": ["client_credentials"],
            "responseTypes": [],
            "clientCredentialsScopes": ["read"],
            "jwksUri": jwks_uri(client_id),
            "createdAt": Utc::now(),
            "updatedAt": Utc::now(),
        });
        self.server.insert("oauthClient", client).await;
    }

    /// Publishes the next key too.
    fn publish(&self) {
        let keys = self.both_keys();
        self.fetch.set(move |_| Ok(http::json(&keys)));
    }

    fn both_keys(&self) -> Value {
        json!({ "keys": [self.key.jwk(), self.next.jwk()] })
    }

    /// Requests a token with an assertion.
    pub async fn verify(&self, key: &Key) -> Outcome {
        self.verify_as(CLIENT, key).await
    }

    async fn verify_as(&self, client_id: &str, key: &Key) -> Outcome {
        let claims = assertion_claims(client_id, &endpoint("token"));
        self.verify_claims(key, claims).await
    }

    async fn verify_claims(&self, key: &Key, claims: Value) -> Outcome {
        let response = request_token(&self.server, &key.sign(claims)).await;
        outcome(&response)
    }

    /// Makes the server load the keys of a client. The assertion has no valid
    /// signature, which saves most of the time.
    async fn load_keys(&self, client_id: &str) {
        use base64::Engine;
        let engine = base64::engine::general_purpose::URL_SAFE_NO_PAD;
        let header = json!({ "alg": self.key.alg, "kid": self.key.kid });
        let claims = assertion_claims(client_id, &endpoint("token"));
        let [header, claims] = [header, claims].map(|part| engine.encode(part.to_string()));
        let response = request_token(&self.server, &format!("{header}.{claims}.AAAA")).await;
        assert_eq!(outcome(&response), (401, SIGNATURE.into()));
    }

    /// Verifies assertions that all arrive before keys are loaded for any.
    async fn verify_together(&self, count: usize, key: &Key) -> Vec<bool> {
        self.arrivals.expect(count);
        let mut outcomes: Vec<_> = join_all((0..count).map(|_| self.verify(key)))
            .await
            .into_iter()
            .map(|outcome| outcome.0 == 200)
            .collect();
        outcomes.sort_unstable();
        outcomes
    }

    /// Answers requests once the transport was asked for this many more times.
    /// Assertions ask right before they join a request: for the keys, and
    /// again when the cached keys do not have theirs.
    fn answer_after_loads(
        &self,
        loads: usize,
        answer: impl Fn() -> FetchedResource + Send + Sync + 'static,
    ) {
        let expected = *self.loads.borrow() + loads;
        let loads = self.loads.clone();
        self.fetch.set_async(move |_| {
            let (mut loads, answer) = (loads.subscribe(), answer());
            Box::pin(async move {
                loads.wait_for(|loads| *loads >= expected).await.unwrap();
                Ok(answer)
            })
        });
    }

    #[track_caller]
    fn assert_fetches(&self, count: usize) {
        assert_eq!(self.fetch.count(), count);
    }
}

fn outcome(response: &TestResponse) -> Outcome {
    let body = response.json();
    let description = body["error_description"].as_str().unwrap_or_default();
    (response.status(), description.to_owned())
}

/// Requests a token without anything but an assertion.
async fn request_token(server: &Server, assertion: &str) -> TestResponse {
    let form = [
        ("grant_type", "client_credentials"),
        ("client_assertion_type", CLIENT_ASSERTION_TYPE),
        ("client_assertion", assertion),
    ];
    server.token(&form).await
}

fn accepted() -> Outcome {
    (200, String::new())
}

/// Waits until this many requests for keys were made.
pub async fn wait_for_fetches(fetch: &MockFetch, count: usize) {
    while fetch.count() < count {
        tokio::task::yield_now().await;
    }
}

// The key sets of discovered clients.

#[tokio::test]
async fn providers_do_not_share_key_sets() {
    let (a, b) = (Discovered::default().await, Discovered::default().await);
    for it in [&a, &b] {
        assert_eq!(it.verify(&it.key).await, accepted());
        it.assert_fetches(1);
    }
}

#[tokio::test]
async fn loads_the_keys_again_for_an_unknown_key_only() {
    let it = Discovered::default().await;
    assert_eq!(it.verify(&it.key).await, accepted());
    // The signature of a known key is wrong.
    let forged = Key::with_kid("ES256", "old");
    assert_eq!(it.verify(&forged).await, (401, SIGNATURE.into()));
    it.assert_fetches(1);

    it.publish();
    for _ in 0..2 {
        assert_eq!(it.verify(&it.next).await, accepted());
        it.assert_fetches(2);
    }
}

#[tokio::test]
async fn concurrent_assertions_share_a_request() {
    let it = Discovered::default().await;
    let keys = it.key.jwks();
    it.answer_after_loads(5, move || http::json(&keys));
    assert_eq!(it.verify_together(5, &it.key).await, [true; 5]);
    it.assert_fetches(1);
    let keys = it.both_keys();
    it.answer_after_loads(10, move || http::json(&keys));
    assert_eq!(it.verify_together(5, &it.next).await, [true; 5]);
    it.assert_fetches(2);
}

#[tokio::test]
async fn requests_that_shared_a_failure_try_again_once() {
    let it = Discovered::default().await;
    assert_eq!(it.verify(&it.key).await, accepted());
    it.answer_after_loads(6, || http::status(500));
    assert_eq!(it.verify_together(3, &it.next).await, [false; 3]);
    it.assert_fetches(3);

    // Only the first request fails, with an error or an invalid key set.
    for failure in [
        http::status(500),
        http::json(&json!({ "keys": "malformed" })),
    ] {
        let it = Discovered::default().await;
        assert_eq!(it.verify(&it.key).await, accepted());
        let (keys, failure) = (it.both_keys(), Mutex::new(Some(failure)));
        it.answer_after_loads(6, move || {
            let failure = failure.lock().unwrap().take();
            failure.unwrap_or_else(|| http::json(&keys))
        });
        assert_eq!(it.verify_together(3, &it.next).await, [false, true, true]);
        it.assert_fetches(3);
    }
}

#[tokio::test]
async fn an_assertion_does_not_join_an_earlier_request() {
    let it = Discovered::default().await;
    assert_eq!(it.verify(&it.key).await, accepted());
    let ghost = Key::with_kid("ES256", "ghost");
    let release = Arc::new(Notify::new());
    let (held, keys) = (release.clone(), it.key.jwks());
    it.fetch.set_async(move |_| {
        let (held, response) = (held.clone(), http::json(&keys));
        Box::pin(async move {
            held.notified().await;
            Ok(response)
        })
    });
    let (refused, ()) = tokio::join!(it.verify(&ghost), async {
        wait_for_fetches(&it.fetch, 2).await;
        it.publish();
        assert_eq!(it.verify(&it.next).await, accepted());
        release.notify_one();
    });
    assert_eq!(refused, (401, SIGNATURE.into()));
    it.assert_fetches(3);
}

#[tokio::test]
async fn the_answer_of_the_later_request_wins() {
    let it = Discovered::default().await;
    assert_eq!(it.verify(&it.key).await, accepted());
    let release = Arc::new(Notify::new());
    let (held, keys) = (release.clone(), it.key.jwks());
    it.fetch.set_async(move |_| {
        let (held, response) = (held.clone(), http::json(&keys));
        Box::pin(async move {
            held.notified().await;
            Ok(response)
        })
    });
    let mut loads = it.loads.subscribe();
    let (early, ()) = tokio::join!(it.verify_together(2, &it.next), async {
        // Both wait for the same request.
        loads.wait_for(|loads| *loads == 5).await.unwrap();
        it.assert_fetches(2);
        it.publish();
        assert_eq!(it.verify(&it.next).await, accepted());
        release.notify_one();
    });
    assert_eq!(early, [true, true]);
    it.assert_fetches(3);
}

#[tokio::test(start_paused = true)]
async fn a_request_that_hangs_is_replaced() {
    let it = Discovered::default().await;
    assert_eq!(it.verify(&it.key).await, accepted());
    it.fetch.set_async(|_| Box::pin(futures::future::pending()));
    assert_eq!(it.verify(&it.next).await, (401, SIGNATURE.into()));
    it.publish();
    assert_eq!(it.verify(&it.next).await, accepted());
    it.assert_fetches(3);
}

/// How often the keys of a client were requested.
fn fetches_of(it: &Discovered, client_id: &str) -> usize {
    let uri = jwks_uri(client_id);
    it.fetch.urls().iter().filter(|url| **url == uri).count()
}

fn numbered(name: &str, index: usize) -> String {
    format!("https://{name}-{index}.example.com/client.json")
}

#[tokio::test]
async fn keeps_the_500_key_sets_used_last() {
    let it = Discovered::default().await;
    let ids: Vec<_> = (0..501).map(|index| numbered("lru", index)).collect();
    for id in &ids {
        it.add_client(id).await;
    }
    for id in &ids[..500] {
        it.load_keys(id).await;
    }

    // Failures do not displace key sets.
    let keys = it.key.jwks();
    it.fetch.set(move |request| {
        let is_failing = request.url.as_str().contains("failing");
        Ok(if is_failing {
            http::status(503)
        } else {
            http::json(&keys)
        })
    });
    for index in 0..20 {
        let id = numbered("failing", index);
        it.add_client(&id).await;
        assert_eq!(it.verify_as(&id, &it.key).await.0, 400);
    }

    assert_eq!(it.verify_as(&ids[0], &it.key).await, accepted());
    assert_eq!(fetches_of(&it, &ids[0]), 1);
    assert_eq!(it.verify_as(&ids[500], &it.key).await, accepted());
    assert_eq!(it.verify_as(&ids[0], &it.key).await, accepted());
    assert_eq!(fetches_of(&it, &ids[0]), 1);
    assert_eq!(it.verify_as(&ids[1], &it.key).await, accepted());
    assert_eq!(fetches_of(&it, &ids[1]), 2);
}

#[tokio::test]
async fn a_key_set_that_was_loaded_again_counts_as_used() {
    let it = Discovered::default().await;
    let ids: Vec<_> = (0..1000).map(|index| numbered("lru", index)).collect();
    for id in &ids {
        it.add_client(id).await;
    }
    for id in &ids[..500] {
        it.load_keys(id).await;
    }
    let release = Arc::new(Notify::new());
    let (held, keys, both) = (release.clone(), it.key.jwks(), it.both_keys());
    let rotated = jwks_uri(&ids[0]);
    it.fetch.set_async(move |request| {
        let is_rotated = request.url.as_str() == rotated;
        let response = http::json(if is_rotated { &both } else { &keys });
        let held = held.clone();
        Box::pin(async move {
            if is_rotated {
                held.notified().await;
            }
            Ok(response)
        })
    });
    let (outcome, ()) = tokio::join!(it.verify_as(&ids[0], &it.next), async {
        while fetches_of(&it, &ids[0]) < 2 {
            tokio::task::yield_now().await;
        }
        for id in &ids[500..510] {
            it.load_keys(id).await;
        }
        release.notify_one();
    });
    assert_eq!(outcome, accepted());
    for id in &ids[510..] {
        it.load_keys(id).await;
    }
    assert_eq!(it.verify_as(&ids[0], &it.next).await, accepted());
    assert_eq!(fetches_of(&it, &ids[0]), 2);
}

#[tokio::test]
async fn does_not_cache_invalid_key_sets() {
    let rsa = Key::with_kid("RS256", "remote-key");
    let change = |changes: Value| {
        let mut jwk = rsa.jwk();
        jwk.as_object_mut().unwrap().extend(object(changes));
        json!({ "keys": [jwk] })
    };
    let with = |members: Value| {
        let mut jwk = members;
        jwk["kid"] = "remote-key".into();
        json!({ "keys": [jwk] })
    };
    let private = serde_json::to_value(&rsa.private).unwrap();
    let modulus = rsa.jwk()["n"].clone();
    for (name, keys) in [
        ("array", json!([rsa.jwk()])),
        (
            "symmetric",
            with(json!({ "kty": "oct", "k": "c3ltbWV0cmlj", "alg": "RS256" })),
        ),
        ("private", with(private)),
        (
            "malformed",
            with(json!({ "kty": "RSA", "n": modulus, "alg": "RS256" })),
        ),
        ("unsupported algorithm", change(json!({ "alg": "HS256" }))),
        ("incompatible algorithm", change(json!({ "alg": "ES256" }))),
        (
            "wrong curve",
            with(json!({ "kty": "EC", "crv": "P-256", "x": "x", "y": "y", "alg": "ES384" })),
        ),
        (
            "Ed448",
            with(json!({ "kty": "OKP", "crv": "Ed448", "x": "public-x", "alg": "EdDSA" })),
        ),
    ] {
        let it = Discovered::default().await;
        it.fetch.set(move |_| Ok(http::json(&keys)));
        assert_ne!(it.verify(&rsa).await.0, 200, "{name}");
        it.assert_fetches(1);
        let keys = rsa.jwks();
        it.fetch.set(move |_| Ok(http::json(&keys)));
        assert_eq!(it.verify(&rsa).await, accepted(), "{name}");
        it.assert_fetches(2);
    }
}

// The lifetime of assertions.

#[tokio::test]
async fn tolerates_a_configured_clock_skew() {
    let skewed = |tolerance| OAuthOptions {
        assertion_clock_tolerance: Some(tolerance),
        ..options()
    };
    let refused = (401, SIGNATURE.to_owned());
    // At most a minute is tolerated.
    for (tolerance, near, far) in [(30, 5, 60), (3600, 50, 120)] {
        let it = Discovered::new(None, skewed(tolerance)).await;
        for (claim, offset, expected) in [
            ("nbf", near, accepted()),
            ("nbf", far, refused.clone()),
            ("exp", -near, accepted()),
            ("exp", -far, refused.clone()),
        ] {
            let mut claims = assertion_claims(CLIENT, &endpoint("token"));
            claims[claim] = (now() + offset).into();
            let outcome = it.verify_claims(&it.key, claims).await;
            assert_eq!(outcome, expected, "{claim} {offset}");
        }
    }
}

async fn consume(server: &Server, tolerance: Option<i64>, claims: Value) -> Result<(), Failure> {
    let context = server.auth.context().await.unwrap();
    let ctx = Arc::new(AuthEndpointContext::new(context));
    let options = OAuthOptions {
        assertion_clock_tolerance: tolerance,
        ..options()
    };
    let mut payload = json!({ "aud": endpoint("token"), "jti": random(32) });
    payload.as_object_mut().unwrap().extend(object(claims));
    let payload = object(payload);
    let namespace = "private_key_jwt:some-client";
    consume_client_assertion(&ctx, &options, namespace, &payload, &endpoint("token"))
        .await
        .map_err(Failure::from)
}

#[tokio::test]
async fn remembers_assertions_for_as_long_as_they_are_accepted() {
    let server = Server::new(options()).await;
    let exp = now() - 5;
    consume(&server, Some(30), json!({ "exp": exp }))
        .await
        .unwrap();
    let rows = server.records("oauthClientAssertion").await;
    assert_eq!(rows.len(), 1);
    let expires_at: DateTime<Utc> = text(&rows[0], "expiresAt").parse().unwrap();
    assert_eq!(expires_at.timestamp(), exp + 30);

    for (tolerance, past) in [(30, 60), (3600, 120)] {
        let expired = json!({ "exp": now() - past });
        let failure = consume(&server, Some(tolerance), expired)
            .await
            .unwrap_err();
        assert_eq!(failure.error(), "invalid_client");
        assert_eq!(failure.description(), "client assertion has expired");
    }
}

#[tokio::test]
async fn tolerates_clock_skew_of_the_issue_date() {
    let server = Server::new(options()).await;
    let issued = |ago| json!({ "exp": now() + 60, "iat": now() - ago });
    consume(&server, Some(30), issued(310)).await.unwrap();
    let failure = consume(&server, Some(30), issued(400)).await.unwrap_err();
    assert_eq!(failure.error(), "invalid_client");
    let expected = "client assertion iat is too far in the past (max 300s)";
    assert_eq!(failure.description(), expected);
}

// The ids of redeemed assertions.

/// Refuses ids that are not ObjectIds, like MongoDB does.
struct ObjectIds(Arc<dyn DbAdapter>);

#[async_trait]
impl DbAdapter for ObjectIds {
    fn id(&self) -> &str {
        self.0.id()
    }

    async fn create(&self, mut args: CreateArgs) -> Result<DbRecord> {
        let id = args
            .data
            .get("id")
            .and_then(|id| id.as_str().map(str::to_owned));
        let id = id.unwrap_or_else(|| hex::encode(rand::random::<[u8; 12]>()));
        if id.len() != 24 || hex::decode(&id).is_err() {
            return Err(Error::msg(format!("Malformed ObjectID: {id}")));
        }
        args.data.insert("id".into(), id.into());
        args.force_allow_id = true;
        self.0.create(args).await
    }

    async fn find_one(&self, args: FindOneArgs) -> Result<Option<DbRecord>> {
        self.0.find_one(args).await
    }

    async fn find_many(&self, args: FindManyArgs) -> Result<Vec<DbRecord>> {
        self.0.find_many(args).await
    }

    async fn count(&self, args: WhereArgs) -> Result<u64> {
        self.0.count(args).await
    }

    async fn update(&self, args: UpdateArgs) -> Result<Option<DbRecord>> {
        self.0.update(args).await
    }

    async fn update_many(&self, args: UpdateArgs) -> Result<u64> {
        self.0.update_many(args).await
    }

    async fn delete(&self, args: WhereArgs) -> Result<()> {
        self.0.delete(args).await
    }

    async fn delete_many(&self, args: WhereArgs) -> Result<u64> {
        self.0.delete_many(args).await
    }

    async fn consume_one(&self, args: WhereArgs) -> Result<Option<DbRecord>> {
        self.0.consume_one(args).await
    }

    async fn increment_one(&self, args: IncrementArgs) -> Result<Option<DbRecord>> {
        self.0.increment_one(args).await
    }

    async fn transaction<'a>(&'a self, mut callback: TransactionCallback<'a>) -> Result<()> {
        let wrapped = Box::new(move |inner| callback(Arc::new(ObjectIds(inner)) as _));
        self.0.transaction(wrapped).await
    }

    fn options(&self) -> Option<&AdapterOptions> {
        self.0.options()
    }

    fn uses_object_id_key(&self, _model: &str) -> bool {
        true
    }
}

fn with_ids(strategy: GenerateId) -> BetterAuthOptions {
    let mut advanced = AdvancedOptions::default();
    advanced.database.generate_id = Some(strategy);
    BetterAuthOptions {
        advanced,
        plugins: plugins(options()),
        ..Default::default()
    }
}

#[tokio::test]
async fn accepts_an_assertion_once_whatever_ids_look_like() {
    let object_ids = BetterAuthOptions {
        database: Some(DatabaseOption::Factory(Callback(Arc::new(|options| {
            let adapter: Arc<dyn DbAdapter> = MemoryDb::default().adapter(options)?;
            Ok::<_, Error>(Arc::new(ObjectIds(adapter)) as Arc<dyn DbAdapter>)
        })))),
        ..with_ids(GenerateId::Disabled)
    };
    for options in [with_ids(GenerateId::Uuid), object_ids] {
        let server = Server::without_user(options).await;
        let claims = json!({ "exp": now() + 120, "jti": random(32) });
        let attempts = (0..3).map(|_| consume(&server, None, claims.clone()));
        let (accepted, refused): (Vec<_>, Vec<_>) = join_all(attempts)
            .await
            .into_iter()
            .partition(Result::is_ok);
        assert_eq!((accepted.len(), refused.len()), (1, 2));
        for failure in refused.into_iter().filter_map(Result::err) {
            assert_eq!(failure.error(), "invalid_client");
            let expected = "client assertion jti has already been used";
            assert_eq!(failure.description(), expected);
        }
    }

    // The database picks serial ids, so there is nothing to compare.
    let server = Server::without_user(with_ids(GenerateId::Serial)).await;
    consume(&server, None, json!({ "exp": now() + 120 }))
        .await
        .unwrap();
}

// Clients of this server.

const CUSTOM_ISSUER: &str = "https://issuer.example.com";
const JWKS_URI: &str = "https://trusted.example.com/.well-known/jwks.json";

struct Managed {
    server: Server,
    key: Key,
    client: Value,
    fetch: MockFetch,
}

fn native(fields: Value) -> Value {
    let mut body = json!({
        "redirect_uris": [CALLBACK],
        "application_type": "native",
        "skip_consent": true,
    });
    body.as_object_mut().unwrap().extend(object(fields));
    body
}

impl Managed {
    async fn new() -> Self {
        let key = Key::with_kid("RS256", "test-key-1");
        let fetch = MockFetch::json(key.jwks());
        let options = OAuthOptions {
            assertion_max_lifetime: Some(300),
            fetch: fetch.shared(),
            ..options()
        };
        let trusted = TrustedOrigins::Static(strings(&["https://trusted.example.com"]));
        let server = Server::with(BetterAuthOptions {
            trusted_origins: Some(trusted),
            plugins: plugins_for(options, CUSTOM_ISSUER),
            ..Default::default()
        })
        .await;
        let body = native(json!({
            "token_endpoint_auth_method": "private_key_jwt",
            "jwks": key.jwks(),
        }));
        let client = server.admin_client(body).await;
        assert_eq!(client.get("client_secret"), None);
        Self {
            server,
            key,
            client,
            fetch,
        }
    }

    fn id(&self) -> &str {
        text(&self.client, "client_id")
    }

    fn assertion(&self, audience: &str) -> String {
        self.key.assertion(self.id(), audience)
    }

    async fn send(&self, path: &str, assertion: &str, form: &[(&str, &str)]) -> TestResponse {
        let mut form = form.to_vec();
        form.push(("client_assertion_type", CLIENT_ASSERTION_TYPE));
        form.push(("client_assertion", assertion));
        self.server.form_with(path, &HeaderMap::new(), &form).await
    }

    /// Redeems a new code with an assertion.
    async fn redeem(&self, client: &Value, assertion: &str) -> TestResponse {
        let scope = "openid profile offline_access";
        let grant = self.server.code_for(client, scope, &[]).await;
        let form = [
            ("grant_type", "authorization_code"),
            ("client_id", text(client, "client_id")),
            ("code", &grant.code),
            ("code_verifier", &grant.verifier),
            ("redirect_uri", CALLBACK),
        ];
        self.send("/oauth2/token", assertion, &form).await
    }
}

#[tokio::test]
async fn redeems_a_code_with_an_assertion() {
    let it = Managed::new().await;
    for audience in [endpoint("token").as_str(), CUSTOM_ISSUER] {
        let tokens = assert_ok(&it.redeem(&it.client, &it.assertion(audience)).await);
        assert!(tokens["access_token"].is_string());
        assert_eq!(tokens["token_type"], "Bearer");
    }
    it.fetch.clear();

    let body = native(json!({
        "token_endpoint_auth_method": "private_key_jwt",
        "jwks_uri": JWKS_URI,
    }));
    let client = it.server.admin_client(body).await;
    assert_eq!(client.get("client_secret"), None);
    let assertion = it
        .key
        .assertion(text(&client, "client_id"), &endpoint("token"));
    assert_ok(&it.redeem(&client, &assertion).await);
    let requests = it.fetch.requests();
    assert_eq!(requests.len(), 1);
    assert_eq!(requests[0].url.as_str(), JWKS_URI);
    assert_eq!(requests[0].headers["accept"], "application/json");
}

#[tokio::test]
async fn refuses_wrong_assertions() {
    let it = Managed::new().await;
    let audience = endpoint("token");
    let claims = |changes: Value| {
        let mut claims = assertion_claims(it.id(), &audience);
        claims.as_object_mut().unwrap().extend(object(changes));
        claims
    };
    let other = Key::with_kid("ES256", "test-key-1");
    let unsigned = {
        let mut claims = claims(json!({}));
        claims.as_object_mut().unwrap().remove("jti");
        it.key.sign(claims)
    };
    for (name, assertion, status, description) in [
        ("wrong key", other.sign(claims(json!({}))), 401, SIGNATURE),
        (
            "not valid for a moment",
            it.key.sign(claims(json!({ "nbf": now() + 5 }))),
            401,
            SIGNATURE,
        ),
        (
            "not valid for an hour",
            it.key.sign(claims(json!({ "nbf": now() + 3600 }))),
            401,
            SIGNATURE,
        ),
        (
            "expired",
            it.key.sign(claims(json!({ "exp": now() - 60 }))),
            401,
            SIGNATURE,
        ),
        (
            "wrong audience",
            it.key.sign(claims(
                json!({ "aud": "https://wrong-server.example.com/token" }),
            )),
            401,
            SIGNATURE,
        ),
        (
            "long lifetime",
            it.key.sign(claims(json!({ "exp": now() + 3600 }))),
            400,
            "client assertion exp is too far in the future (max 300s)",
        ),
        (
            "old",
            it.key.sign(claims(json!({ "iat": now() - 600 }))),
            400,
            "client assertion iat is too far in the past (max 300s)",
        ),
        (
            "no jti",
            unsigned,
            400,
            "client assertion must include jti claim",
        ),
    ] {
        let response = it.redeem(&it.client, &assertion).await;
        let refused = assert_error(&response, status, "invalid_client");
        assert_eq!(refused, description, "{name}");
        let headers = response.headers();
        if status == 401 {
            assert_eq!(headers["www-authenticate"], "Basic realm=\"oauth\"");
            assert_eq!(headers["access-control-expose-headers"], "WWW-Authenticate");
        } else {
            assert!(!headers.contains_key("www-authenticate"));
        }
    }

    let unknown = it.key.assertion("no-such-client", &audience);
    let response = request_token(&it.server, &unknown).await;
    assert_eq!(
        assert_error(&response, 400, "invalid_client"),
        "client not found"
    );
}

#[tokio::test]
async fn refuses_symmetric_assertions() {
    use base64::Engine;
    use hmac::{Hmac, Mac};
    let it = Managed::new().await;
    let encode =
        |value: &Value| base64::engine::general_purpose::URL_SAFE_NO_PAD.encode(value.to_string());
    let claims = assertion_claims(it.id(), &endpoint("token"));
    let input = format!("{}.{}", encode(&json!({ "alg": "HS256" })), encode(&claims));
    let mut mac = Hmac::<sha2::Sha256>::new_from_slice(&[7; 32]).unwrap();
    mac.update(input.as_bytes());
    let signature = mac.finalize().into_bytes();
    let signature = base64::engine::general_purpose::URL_SAFE_NO_PAD.encode(signature);
    let response = it.redeem(&it.client, &format!("{input}.{signature}")).await;
    let description = assert_error(&response, 400, "invalid_client");
    assert!(description.contains("unsupported assertion signing algorithm"));
}

#[tokio::test]
async fn an_assertion_is_redeemed_once() {
    let it = Managed::new().await;
    let expected = "client assertion jti has already been used";
    let claims = |jti: &str| {
        let mut claims = assertion_claims(it.id(), &endpoint("token"));
        claims["jti"] = jti.into();
        it.key.sign(claims)
    };
    assert_ok(&it.redeem(&it.client, &claims("same")).await);
    let replayed = it.redeem(&it.client, &claims("same")).await;
    assert_eq!(assert_error(&replayed, 400, "invalid_client"), expected);
    assert!(!replayed.headers().contains_key("www-authenticate"));

    let assertion = claims("concurrent");
    let (first, second) = tokio::join!(
        it.redeem(&it.client, &assertion),
        it.redeem(&it.client, &assertion)
    );
    let mut statuses = [first.status(), second.status()];
    statuses.sort_unstable();
    assert_eq!(statuses, [200, 400]);
}

#[tokio::test]
async fn clients_with_a_secret_cannot_use_assertions() {
    let it = Managed::new().await;
    let client = it.server.client(true).await;
    let assertion = it
        .key
        .assertion(text(&client, "client_id"), &endpoint("token"));
    let response = it.redeem(&client, &assertion).await;
    assert_error(&response, 400, "invalid_client");
}

#[tokio::test]
async fn introspects_and_revokes_with_assertions() {
    let it = Managed::new().await;
    let unrelated = "https://unrelated.example.com/introspect";
    let audiences = [
        json!([CUSTOM_ISSUER, unrelated]),
        json!(endpoint("introspect")),
    ];
    for audience in audiences {
        let tokens = it.redeem(&it.client, &it.assertion(CUSTOM_ISSUER)).await;
        let tokens = assert_ok(&tokens);
        let mut claims = assertion_claims(it.id(), "");
        claims["aud"] = audience;
        let form = [
            ("token", text(&tokens, "access_token")),
            ("token_type_hint", "access_token"),
        ];
        let answer = it
            .send("/oauth2/introspect", &it.key.sign(claims), &form)
            .await;
        let answer = assert_ok(&answer);
        assert_eq!(answer["active"], true);
        assert_eq!(answer["client_id"], it.id());
    }
    for audience in [CUSTOM_ISSUER, &endpoint("revoke")] {
        let tokens = it.redeem(&it.client, &it.assertion(CUSTOM_ISSUER)).await;
        let tokens = assert_ok(&tokens);
        let form = [
            ("token", text(&tokens, "refresh_token")),
            ("token_type_hint", "refresh_token"),
        ];
        let answer = it
            .send("/oauth2/revoke", &it.assertion(audience), &form)
            .await;
        assert_eq!((answer.status(), answer.json()), (200, Value::Null));
    }
}

#[tokio::test]
async fn validates_keys_at_registration() {
    let it = Managed::new().await;
    let keys = json!({ "keys": [{ "kty": "RSA", "n": "test", "e": "test-exponent" }] });
    let elsewhere = "https://untrusted.example.com/.well-known/jwks.json";
    for (fields, is_accepted) in [
        (json!({ "jwks": keys, "jwks_uri": JWKS_URI }), false),
        (json!({}), false),
        (
            json!({ "jwks_uri": "http://example.com/.well-known/jwks.json" }),
            false,
        ),
        (json!({ "jwks_uri": elsewhere }), false),
        (
            json!({ "token_endpoint_auth_method": "client_secret_post", "jwks": keys }),
            true,
        ),
    ] {
        let mut body = json!({
            "redirect_uris": ["https://example.com/callback"],
            "token_endpoint_auth_method": "private_key_jwt",
        });
        body.as_object_mut().unwrap().extend(object(fields.clone()));
        let created = it.server.as_user("adminCreateOAuthClient", body).await;
        match created {
            Ok(_) => assert!(is_accepted, "{fields}"),
            Err(failure) => assert_eq!((failure.status, is_accepted), (400, false), "{fields}"),
        }
    }
}
