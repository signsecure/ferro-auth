//! Pluggable async `StripeClient` trait, live HTTP `ReqwestStripeClient` (form-encoded
//! REST API with `Policy::none()`, timeouts, and bounded response reads), and
//! full in-memory `InMemoryStripeClient` for offline testing.

use std::fmt;
use std::sync::{Arc, Mutex};
use std::time::Duration;

use async_trait::async_trait;
use better_auth_core::error::{Error, Result};
use indexmap::IndexMap;
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};

use crate::metadata::StripeMetadata;
use crate::webhook_signature::verify_stripe_signature;

/// Maximum response body size read by [`ReqwestStripeClient`] (4 MiB).
pub const MAX_STRIPE_RESPONSE_BYTES: usize = 4 * 1024 * 1024;

/// Structured Stripe API error carrying optional Stripe error `code` (e.g. `"resource_missing"`).
#[derive(Debug, Clone)]
pub struct StripeApiError {
    pub code: Option<String>,
    pub message: String,
    pub status: Option<u16>,
}

impl StripeApiError {
    pub fn new(message: impl Into<String>) -> Self {
        Self {
            code: None,
            message: message.into(),
            status: None,
        }
    }

    pub fn with_code(code: impl Into<String>, message: impl Into<String>) -> Self {
        Self {
            code: Some(code.into()),
            message: message.into(),
            status: None,
        }
    }
}

impl fmt::Display for StripeApiError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.message)
    }
}

impl std::error::Error for StripeApiError {}

pub type StripeResult<T> = std::result::Result<T, StripeApiError>;

/// Minimal Stripe Customer representation.
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct StripeCustomer {
    pub id: String,
    #[serde(default)]
    pub email: Option<String>,
    #[serde(default)]
    pub name: Option<String>,
    #[serde(default)]
    pub deleted: bool,
    #[serde(default)]
    pub metadata: StripeMetadata,
}

/// Recurring configuration on a Stripe Price.
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct StripeRecurring {
    #[serde(default)]
    pub interval: Option<String>,
    #[serde(default)]
    pub usage_type: Option<String>,
}

/// Minimal Stripe Price representation.
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct StripePrice {
    pub id: String,
    #[serde(default)]
    pub lookup_key: Option<String>,
    #[serde(default)]
    pub recurring: Option<StripeRecurring>,
}

/// Minimal Stripe SubscriptionItem representation.
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct StripeSubscriptionItem {
    pub id: String,
    pub price: StripePrice,
    #[serde(default)]
    pub quantity: Option<u64>,
    #[serde(default)]
    pub current_period_start: i64,
    #[serde(default)]
    pub current_period_end: i64,
}

/// List wrapper used in Stripe Subscription items.
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct StripeList<T> {
    #[serde(default)]
    pub data: Vec<T>,
    #[serde(default)]
    pub has_more: bool,
}

/// Schedule reference on a Stripe Subscription (string ID or expanded object).
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(untagged)]
pub enum StripeScheduleRef {
    Id(String),
    Expanded { id: String },
}

impl StripeScheduleRef {
    #[must_use]
    pub fn id(&self) -> &str {
        match self {
            Self::Id(s) => s,
            Self::Expanded { id } => id,
        }
    }
}

/// Minimal Stripe Subscription representation.
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct StripeSubscription {
    pub id: String,
    #[serde(default)]
    pub customer: String,
    #[serde(default)]
    pub status: String,
    #[serde(default)]
    pub items: StripeList<StripeSubscriptionItem>,
    #[serde(default)]
    pub cancel_at_period_end: bool,
    #[serde(default)]
    pub cancel_at: Option<i64>,
    #[serde(default)]
    pub canceled_at: Option<i64>,
    #[serde(default)]
    pub ended_at: Option<i64>,
    #[serde(default)]
    pub trial_start: Option<i64>,
    #[serde(default)]
    pub trial_end: Option<i64>,
    #[serde(default)]
    pub metadata: StripeMetadata,
    #[serde(default)]
    pub schedule: Option<StripeScheduleRef>,
    #[serde(default)]
    pub cancellation_details: Option<Value>,
}

/// Minimal Stripe Checkout Session representation.
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct StripeCheckoutSession {
    pub id: String,
    #[serde(default)]
    pub url: Option<String>,
    #[serde(default)]
    pub mode: Option<String>,
    #[serde(default)]
    pub status: Option<String>,
    #[serde(default)]
    pub payment_status: Option<String>,
    #[serde(default)]
    pub customer: Option<String>,
    #[serde(default)]
    pub subscription: Option<Value>,
    #[serde(default)]
    pub client_reference_id: Option<String>,
    #[serde(default)]
    pub metadata: StripeMetadata,
}

impl StripeCheckoutSession {
    /// Extracts the subscription ID whether `subscription` is a string ID or expanded object.
    #[must_use]
    pub fn subscription_id(&self) -> Option<&str> {
        match self.subscription.as_ref()? {
            Value::String(s) if !s.is_empty() => Some(s.as_str()),
            Value::Object(obj) => obj.get("id").and_then(Value::as_str),
            _ => None,
        }
    }
}

/// Minimal Stripe Billing Portal Session representation.
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct StripeBillingPortalSession {
    #[serde(default)]
    pub id: String,
    pub url: String,
}

/// Schedule phase item.
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct StripeSchedulePhaseItem {
    pub price: Value,
    #[serde(default)]
    pub quantity: Option<u64>,
}

impl StripeSchedulePhaseItem {
    #[must_use]
    pub fn price_id(&self) -> String {
        match &self.price {
            Value::String(s) => s.clone(),
            Value::Object(obj) => obj
                .get("id")
                .and_then(Value::as_str)
                .unwrap_or_default()
                .to_owned(),
            _ => String::new(),
        }
    }
}

/// Schedule phase.
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct StripeSchedulePhase {
    pub start_date: i64,
    #[serde(default)]
    pub end_date: Option<i64>,
    #[serde(default)]
    pub items: Vec<StripeSchedulePhaseItem>,
}

/// Minimal Stripe Subscription Schedule representation.
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct StripeSubscriptionSchedule {
    pub id: String,
    #[serde(default)]
    pub status: String,
    #[serde(default)]
    pub subscription: Option<Value>,
    #[serde(default)]
    pub metadata: StripeMetadata,
    #[serde(default)]
    pub phases: Vec<StripeSchedulePhase>,
}

impl StripeSubscriptionSchedule {
    #[must_use]
    pub fn subscription_id(&self) -> Option<&str> {
        match self.subscription.as_ref()? {
            Value::String(s) => Some(s.as_str()),
            Value::Object(obj) => obj.get("id").and_then(Value::as_str),
            _ => None,
        }
    }
}

/// Stripe Webhook Event wrapper.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct StripeEvent {
    pub id: String,
    #[serde(rename = "type")]
    pub event_type: String,
    #[serde(default)]
    pub created: i64,
    pub data: StripeEventData,
}

/// Data payload inside a [`StripeEvent`].
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct StripeEventData {
    pub object: Value,
}

/// Per-request Stripe API options (mirrors `Stripe.RequestOptions`).
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct StripeRequestOptions {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub idempotency_key: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub stripe_account: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub api_version: Option<String>,
    #[serde(default, skip_serializing_if = "IndexMap::is_empty")]
    pub headers: IndexMap<String, String>,
}

/// Async Stripe API client abstraction.
#[async_trait]
pub trait StripeClient: Send + Sync {
    async fn customers_create(&self, params: Value) -> StripeResult<StripeCustomer>;
    async fn customers_retrieve(&self, id: &str) -> StripeResult<StripeCustomer>;
    async fn customers_update(&self, id: &str, params: Value) -> StripeResult<StripeCustomer>;
    async fn customers_search(&self, query: &str, limit: u64) -> StripeResult<Vec<StripeCustomer>>;
    async fn customers_list(
        &self,
        email: Option<&str>,
        limit: u64,
    ) -> StripeResult<Vec<StripeCustomer>>;

    async fn prices_list(
        &self,
        lookup_keys: &[String],
        active: bool,
        limit: u64,
    ) -> StripeResult<Vec<StripePrice>>;
    async fn prices_retrieve(&self, id: &str) -> StripeResult<StripePrice>;

    async fn checkout_sessions_create(&self, params: Value) -> StripeResult<StripeCheckoutSession>;
    async fn checkout_sessions_create_with_options(
        &self,
        params: Value,
        _options: Option<&StripeRequestOptions>,
    ) -> StripeResult<StripeCheckoutSession> {
        self.checkout_sessions_create(params).await
    }
    async fn checkout_sessions_retrieve(&self, id: &str) -> StripeResult<StripeCheckoutSession>;

    async fn billing_portal_sessions_create(
        &self,
        params: Value,
    ) -> StripeResult<StripeBillingPortalSession>;

    async fn subscriptions_retrieve(&self, id: &str) -> StripeResult<StripeSubscription>;
    async fn subscriptions_list(
        &self,
        customer: &str,
        status: Option<&str>,
        limit: u64,
    ) -> StripeResult<Vec<StripeSubscription>>;
    async fn subscriptions_update(
        &self,
        id: &str,
        params: Value,
    ) -> StripeResult<StripeSubscription>;

    async fn subscription_schedules_list(
        &self,
        customer: &str,
    ) -> StripeResult<Vec<StripeSubscriptionSchedule>>;
    async fn subscription_schedules_create(
        &self,
        params: Value,
    ) -> StripeResult<StripeSubscriptionSchedule>;
    async fn subscription_schedules_retrieve(
        &self,
        id: &str,
    ) -> StripeResult<StripeSubscriptionSchedule>;
    async fn subscription_schedules_update(
        &self,
        id: &str,
        params: Value,
    ) -> StripeResult<StripeSubscriptionSchedule>;
    async fn subscription_schedules_release(
        &self,
        id: &str,
    ) -> StripeResult<StripeSubscriptionSchedule>;

    /// Verifies the webhook signature and parses the [`StripeEvent`].
    /// Defaults to constant-time HMAC-SHA256 verification via [`verify_stripe_signature`].
    async fn construct_event(
        &self,
        payload: &[u8],
        sig_header: &str,
        secret: &str,
    ) -> Result<StripeEvent> {
        verify_stripe_signature(payload, sig_header, secret, None, None)?;
        serde_json::from_slice::<StripeEvent>(payload)
            .map_err(|e| Error::msg(format!("Failed to parse Stripe event JSON: {e}")))
    }
}

impl fmt::Debug for dyn StripeClient {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("StripeClient")
    }
}

// =========================================================================
// Live HTTP Stripe Client (ReqwestStripeClient)
// =========================================================================

/// Flattens a JSON object into Stripe's bracket-encoded form key-value pairs
/// (e.g. `metadata[userId]=u1`, `items[0][price]=price_1`).
pub fn flatten_json_to_form_pairs(value: &Value, prefix: &str, out: &mut Vec<(String, String)>) {
    match value {
        Value::Null => {}
        Value::Bool(b) => {
            if !prefix.is_empty() {
                out.push((prefix.to_owned(), b.to_string()));
            }
        }
        Value::Number(n) => {
            if !prefix.is_empty() {
                out.push((prefix.to_owned(), n.to_string()));
            }
        }
        Value::String(s) => {
            if !prefix.is_empty() {
                out.push((prefix.to_owned(), s.clone()));
            }
        }
        Value::Array(arr) => {
            for (i, item) in arr.iter().enumerate() {
                let key = if prefix.is_empty() {
                    i.to_string()
                } else {
                    format!("{prefix}[{i}]")
                };
                flatten_json_to_form_pairs(item, &key, out);
            }
        }
        Value::Object(map) => {
            for (k, v) in map {
                let key = if prefix.is_empty() {
                    k.clone()
                } else {
                    format!("{prefix}[{k}]")
                };
                flatten_json_to_form_pairs(v, &key, out);
            }
        }
    }
}

/// Encodes a JSON value into an `application/x-www-form-urlencoded` body matching Stripe's REST API.
#[must_use]
pub fn encode_stripe_form(value: &Value) -> String {
    let mut pairs = Vec::new();
    flatten_json_to_form_pairs(value, "", &mut pairs);
    let mut serializer = url::form_urlencoded::Serializer::new(String::new());
    for (k, v) in pairs {
        serializer.append_pair(&k, &v);
    }
    serializer.finish()
}

/// Live HTTP implementation of [`StripeClient`] speaking Stripe's form-encoded REST API.
///
/// Configured with `redirect::Policy::none()`, connect + request timeouts, and
/// bounded response body reads (`MAX_STRIPE_RESPONSE_BYTES`).
pub struct ReqwestStripeClient {
    api_key: String,
    base_url: String,
    http: reqwest::Client,
}

impl fmt::Debug for ReqwestStripeClient {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("ReqwestStripeClient")
            .field("api_key", &"[redacted]")
            .field("base_url", &self.base_url)
            .finish()
    }
}

impl ReqwestStripeClient {
    /// Creates a client targeting `https://api.stripe.com`.
    pub fn new(api_key: impl Into<String>) -> Result<Self> {
        Self::with_base_url(api_key, "https://api.stripe.com")
    }

    /// Creates a client targeting a custom base URL (e.g. a local mock server).
    pub fn with_base_url(api_key: impl Into<String>, base_url: impl Into<String>) -> Result<Self> {
        let http = reqwest::Client::builder()
            .redirect(reqwest::redirect::Policy::none())
            .connect_timeout(Duration::from_secs(10))
            .timeout(Duration::from_secs(30))
            .build()
            .map_err(|e| Error::msg(format!("Failed to build reqwest client: {e}")))?;
        Ok(Self {
            api_key: api_key.into(),
            base_url: base_url.into().trim_end_matches('/').to_owned(),
            http,
        })
    }

    async fn read_bounded(mut resp: reqwest::Response) -> StripeResult<(u16, Vec<u8>)> {
        let status = resp.status().as_u16();
        let mut buf = Vec::new();
        while let Some(chunk) = resp
            .chunk()
            .await
            .map_err(|e| StripeApiError::new(format!("Failed to read Stripe response: {e}")))?
        {
            if buf.len().saturating_add(chunk.len()) > MAX_STRIPE_RESPONSE_BYTES {
                return Err(StripeApiError::new(
                    "Stripe response exceeded maximum allowed size",
                ));
            }
            buf.extend_from_slice(&chunk);
        }
        Ok((status, buf))
    }

    fn parse_response<T: for<'de> Deserialize<'de>>(status: u16, body: &[u8]) -> StripeResult<T> {
        if !(200..300).contains(&status) {
            let err_json: Value = serde_json::from_slice(body).unwrap_or_default();
            let err_obj = err_json.get("error");
            let code = err_obj
                .and_then(|e| e.get("code"))
                .and_then(Value::as_str)
                .map(str::to_owned);
            let message = err_obj
                .and_then(|e| e.get("message"))
                .and_then(Value::as_str)
                .map(str::to_owned)
                .unwrap_or_else(|| format!("Stripe HTTP error {status}"));
            return Err(StripeApiError {
                code,
                message,
                status: Some(status),
            });
        }
        serde_json::from_slice::<T>(body)
            .map_err(|e| StripeApiError::new(format!("Failed to decode Stripe JSON: {e}")))
    }

    async fn get_json<T: for<'de> Deserialize<'de>>(
        &self,
        path: &str,
        query: &[(String, String)],
    ) -> StripeResult<T> {
        let url = format!("{}{path}", self.base_url);
        let resp = self
            .http
            .get(&url)
            .bearer_auth(&self.api_key)
            .query(query)
            .send()
            .await
            .map_err(|e| StripeApiError::new(format!("Stripe GET request failed: {e}")))?;
        let (status, body) = Self::read_bounded(resp).await?;
        Self::parse_response(status, &body)
    }

    async fn post_form<T: for<'de> Deserialize<'de>>(
        &self,
        path: &str,
        params: &Value,
    ) -> StripeResult<T> {
        self.post_form_with_options(path, params, None).await
    }

    async fn post_form_with_options<T: for<'de> Deserialize<'de>>(
        &self,
        path: &str,
        params: &Value,
        options: Option<&StripeRequestOptions>,
    ) -> StripeResult<T> {
        let url = format!("{}{path}", self.base_url);
        let form_body = encode_stripe_form(params);
        let mut req = self.http.post(&url).bearer_auth(&self.api_key).header(
            reqwest::header::CONTENT_TYPE,
            "application/x-www-form-urlencoded",
        );
        if let Some(opts) = options {
            for (k, v) in &opts.headers {
                req = req.header(k.as_str(), v.as_str());
            }
            if let Some(ref key) = opts.idempotency_key {
                req = req.header("Idempotency-Key", key.as_str());
            }
            if let Some(ref acct) = opts.stripe_account {
                req = req.header("Stripe-Account", acct.as_str());
            }
            if let Some(ref ver) = opts.api_version {
                req = req.header("Stripe-Version", ver.as_str());
            }
        }
        let resp = req
            .body(form_body)
            .send()
            .await
            .map_err(|e| StripeApiError::new(format!("Stripe POST request failed: {e}")))?;
        let (status, body) = Self::read_bounded(resp).await?;
        Self::parse_response(status, &body)
    }
}

/// Percent-encodes a single URL path segment so untrusted IDs cannot inject
/// path traversal (`..`, `/`), query strings (`?`), fragments (`#`), or percent sequences.
fn encode_path_segment(segment: &str) -> String {
    let mut out = String::with_capacity(segment.len());
    for byte in segment.bytes() {
        if byte.is_ascii_alphanumeric() || matches!(byte, b'_' | b'-') {
            out.push(byte as char);
        } else {
            use std::fmt::Write as _;
            let _ = write!(out, "%{byte:02X}");
        }
    }
    out
}

#[async_trait]
impl StripeClient for ReqwestStripeClient {
    async fn customers_create(&self, params: Value) -> StripeResult<StripeCustomer> {
        self.post_form("/v1/customers", &params).await
    }

    async fn customers_retrieve(&self, id: &str) -> StripeResult<StripeCustomer> {
        let id = encode_path_segment(id);
        self.get_json(&format!("/v1/customers/{id}"), &[]).await
    }

    async fn customers_update(&self, id: &str, params: Value) -> StripeResult<StripeCustomer> {
        let id = encode_path_segment(id);
        self.post_form(&format!("/v1/customers/{id}"), &params)
            .await
    }

    async fn customers_search(&self, query: &str, limit: u64) -> StripeResult<Vec<StripeCustomer>> {
        let list: StripeList<StripeCustomer> = self
            .get_json(
                "/v1/customers/search",
                &[
                    ("query".to_owned(), query.to_owned()),
                    ("limit".to_owned(), limit.to_string()),
                ],
            )
            .await?;
        Ok(list.data)
    }

    async fn customers_list(
        &self,
        email: Option<&str>,
        limit: u64,
    ) -> StripeResult<Vec<StripeCustomer>> {
        let mut all = Vec::new();
        let mut starting_after: Option<String> = None;
        loop {
            let mut query = vec![("limit".to_owned(), limit.to_string())];
            if let Some(em) = email {
                query.push(("email".to_owned(), em.to_owned()));
            }
            if let Some(ref after) = starting_after {
                query.push(("starting_after".to_owned(), after.clone()));
            }
            let page: StripeList<StripeCustomer> = self.get_json("/v1/customers", &query).await?;
            let has_more = page.has_more;
            let last_id = page.data.last().map(|c| c.id.clone());
            all.extend(page.data);
            if !has_more || last_id.is_none() {
                break;
            }
            starting_after = last_id;
        }
        Ok(all)
    }

    async fn prices_list(
        &self,
        lookup_keys: &[String],
        active: bool,
        limit: u64,
    ) -> StripeResult<Vec<StripePrice>> {
        let mut query = vec![
            ("active".to_owned(), active.to_string()),
            ("limit".to_owned(), limit.to_string()),
        ];
        for k in lookup_keys {
            query.push(("lookup_keys[]".to_owned(), k.clone()));
        }
        let list: StripeList<StripePrice> = self.get_json("/v1/prices", &query).await?;
        Ok(list.data)
    }

    async fn prices_retrieve(&self, id: &str) -> StripeResult<StripePrice> {
        let id = encode_path_segment(id);
        self.get_json(&format!("/v1/prices/{id}"), &[]).await
    }

    async fn checkout_sessions_create(&self, params: Value) -> StripeResult<StripeCheckoutSession> {
        self.checkout_sessions_create_with_options(params, None)
            .await
    }

    async fn checkout_sessions_create_with_options(
        &self,
        params: Value,
        options: Option<&StripeRequestOptions>,
    ) -> StripeResult<StripeCheckoutSession> {
        self.post_form_with_options("/v1/checkout/sessions", &params, options)
            .await
    }

    async fn checkout_sessions_retrieve(&self, id: &str) -> StripeResult<StripeCheckoutSession> {
        let id = encode_path_segment(id);
        self.get_json(&format!("/v1/checkout/sessions/{id}"), &[])
            .await
    }

    async fn billing_portal_sessions_create(
        &self,
        params: Value,
    ) -> StripeResult<StripeBillingPortalSession> {
        self.post_form("/v1/billing_portal/sessions", &params).await
    }

    async fn subscriptions_retrieve(&self, id: &str) -> StripeResult<StripeSubscription> {
        let id = encode_path_segment(id);
        self.get_json(&format!("/v1/subscriptions/{id}"), &[]).await
    }

    async fn subscriptions_list(
        &self,
        customer: &str,
        status: Option<&str>,
        limit: u64,
    ) -> StripeResult<Vec<StripeSubscription>> {
        let mut all = Vec::new();
        let mut starting_after: Option<String> = None;
        loop {
            let mut query = vec![
                ("customer".to_owned(), customer.to_owned()),
                ("limit".to_owned(), limit.to_string()),
            ];
            if let Some(st) = status {
                query.push(("status".to_owned(), st.to_owned()));
            }
            if let Some(ref after) = starting_after {
                query.push(("starting_after".to_owned(), after.clone()));
            }
            let page: StripeList<StripeSubscription> =
                self.get_json("/v1/subscriptions", &query).await?;
            let has_more = page.has_more;
            let last_id = page.data.last().map(|s| s.id.clone());
            all.extend(page.data);
            if !has_more || last_id.is_none() {
                break;
            }
            starting_after = last_id;
        }
        Ok(all)
    }

    async fn subscriptions_update(
        &self,
        id: &str,
        params: Value,
    ) -> StripeResult<StripeSubscription> {
        let id = encode_path_segment(id);
        self.post_form(&format!("/v1/subscriptions/{id}"), &params)
            .await
    }

    async fn subscription_schedules_list(
        &self,
        customer: &str,
    ) -> StripeResult<Vec<StripeSubscriptionSchedule>> {
        let list: StripeList<StripeSubscriptionSchedule> = self
            .get_json(
                "/v1/subscription_schedules",
                &[("customer".to_owned(), customer.to_owned())],
            )
            .await?;
        Ok(list.data)
    }

    async fn subscription_schedules_create(
        &self,
        params: Value,
    ) -> StripeResult<StripeSubscriptionSchedule> {
        self.post_form("/v1/subscription_schedules", &params).await
    }

    async fn subscription_schedules_retrieve(
        &self,
        id: &str,
    ) -> StripeResult<StripeSubscriptionSchedule> {
        let id = encode_path_segment(id);
        self.get_json(&format!("/v1/subscription_schedules/{id}"), &[])
            .await
    }

    async fn subscription_schedules_update(
        &self,
        id: &str,
        params: Value,
    ) -> StripeResult<StripeSubscriptionSchedule> {
        let id = encode_path_segment(id);
        self.post_form(&format!("/v1/subscription_schedules/{id}"), &params)
            .await
    }

    async fn subscription_schedules_release(
        &self,
        id: &str,
    ) -> StripeResult<StripeSubscriptionSchedule> {
        let id = encode_path_segment(id);
        self.post_form(
            &format!("/v1/subscription_schedules/{id}/release"),
            &json!({}),
        )
        .await
    }
}

// =========================================================================
// In-Memory Mockable Stripe Client (InMemoryStripeClient)
// =========================================================================

/// Recorded API call captured by [`InMemoryStripeClient`].
#[derive(Debug, Clone)]
pub struct RecordedStripeCall {
    pub method: String,
    pub target: Option<String>,
    pub params: Value,
    pub options: Option<StripeRequestOptions>,
}

#[derive(Default)]
struct InMemoryState {
    next_id: u64,
    customers: IndexMap<String, StripeCustomer>,
    prices: IndexMap<String, StripePrice>,
    subscriptions: IndexMap<String, StripeSubscription>,
    checkout_sessions: IndexMap<String, StripeCheckoutSession>,
    schedules: IndexMap<String, StripeSubscriptionSchedule>,
    calls: Vec<RecordedStripeCall>,
    fail_customer_search: bool,
    fail_billing_portal: Option<StripeApiError>,
    fail_checkout_create: Option<StripeApiError>,
    fail_schedule_list: Option<StripeApiError>,
    fail_schedule_release: Option<StripeApiError>,
    fail_subscriptions_retrieve: Option<StripeApiError>,
    fail_subscriptions_list: Option<StripeApiError>,
}

/// Full in-memory [`StripeClient`] implementation for offline tests.
#[derive(Clone, Default)]
pub struct InMemoryStripeClient {
    state: Arc<Mutex<InMemoryState>>,
}

impl fmt::Debug for InMemoryStripeClient {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("InMemoryStripeClient")
            .finish_non_exhaustive()
    }
}

impl InMemoryStripeClient {
    #[must_use]
    pub fn new() -> Arc<Self> {
        Arc::new(Self::default())
    }

    fn next_id(st: &mut InMemoryState, prefix: &str) -> String {
        st.next_id += 1;
        format!("{prefix}_{}", st.next_id)
    }

    pub fn seed_customer(&self, customer: StripeCustomer) {
        self.state
            .lock()
            .unwrap()
            .customers
            .insert(customer.id.clone(), customer);
    }

    pub fn seed_price(&self, price: StripePrice) {
        self.state
            .lock()
            .unwrap()
            .prices
            .insert(price.id.clone(), price);
    }

    pub fn seed_subscription(&self, sub: StripeSubscription) {
        self.state
            .lock()
            .unwrap()
            .subscriptions
            .insert(sub.id.clone(), sub);
    }

    pub fn seed_checkout_session(&self, session: StripeCheckoutSession) {
        self.state
            .lock()
            .unwrap()
            .checkout_sessions
            .insert(session.id.clone(), session);
    }

    pub fn seed_schedule(&self, schedule: StripeSubscriptionSchedule) {
        self.state
            .lock()
            .unwrap()
            .schedules
            .insert(schedule.id.clone(), schedule);
    }

    pub fn set_fail_customer_search(&self, fail: bool) {
        self.state.lock().unwrap().fail_customer_search = fail;
    }

    pub fn set_fail_billing_portal(&self, err: Option<StripeApiError>) {
        self.state.lock().unwrap().fail_billing_portal = err;
    }

    pub fn set_fail_checkout_create(&self, err: Option<StripeApiError>) {
        self.state.lock().unwrap().fail_checkout_create = err;
    }

    pub fn set_fail_schedule_list(&self, err: Option<StripeApiError>) {
        self.state.lock().unwrap().fail_schedule_list = err;
    }

    pub fn set_fail_schedule_release(&self, err: Option<StripeApiError>) {
        self.state.lock().unwrap().fail_schedule_release = err;
    }

    pub fn set_fail_subscriptions_retrieve(&self, err: Option<StripeApiError>) {
        self.state.lock().unwrap().fail_subscriptions_retrieve = err;
    }

    pub fn set_fail_subscriptions_list(&self, err: Option<StripeApiError>) {
        self.state.lock().unwrap().fail_subscriptions_list = err;
    }

    pub fn calls(&self) -> Vec<RecordedStripeCall> {
        self.state.lock().unwrap().calls.clone()
    }

    pub fn calls_for(&self, method: &str) -> Vec<RecordedStripeCall> {
        self.state
            .lock()
            .unwrap()
            .calls
            .iter()
            .filter(|c| c.method == method)
            .cloned()
            .collect()
    }

    pub fn clear_calls(&self) {
        self.state.lock().unwrap().calls.clear();
    }

    pub fn get_customer(&self, id: &str) -> Option<StripeCustomer> {
        self.state.lock().unwrap().customers.get(id).cloned()
    }

    pub fn get_subscription(&self, id: &str) -> Option<StripeSubscription> {
        self.state.lock().unwrap().subscriptions.get(id).cloned()
    }

    pub fn get_schedule(&self, id: &str) -> Option<StripeSubscriptionSchedule> {
        self.state.lock().unwrap().schedules.get(id).cloned()
    }
}

fn parse_metadata(val: Option<&Value>) -> StripeMetadata {
    let mut map = StripeMetadata::new();
    if let Some(Value::Object(obj)) = val {
        for (k, v) in obj {
            if let Some(s) = v.as_str() {
                map.insert(k.clone(), s.to_owned());
            } else if !v.is_null() {
                map.insert(k.clone(), v.to_string());
            }
        }
    }
    map
}

#[async_trait]
impl StripeClient for InMemoryStripeClient {
    async fn customers_create(&self, params: Value) -> StripeResult<StripeCustomer> {
        let mut st = self.state.lock().unwrap();
        st.calls.push(RecordedStripeCall {
            method: "customers.create".to_owned(),
            target: None,
            params: params.clone(),
            options: None,
        });
        let metadata = parse_metadata(params.get("metadata"));
        let prefix = match metadata.get("customerType").map(String::as_str) {
            Some("organization") => "cus_organization",
            _ => "cus_user",
        };
        let id = Self::next_id(&mut st, prefix);
        let customer = StripeCustomer {
            id: id.clone(),
            email: params
                .get("email")
                .and_then(Value::as_str)
                .map(str::to_owned),
            name: params
                .get("name")
                .and_then(Value::as_str)
                .map(str::to_owned),
            deleted: false,
            metadata,
        };
        st.customers.insert(id, customer.clone());
        Ok(customer)
    }

    async fn customers_retrieve(&self, id: &str) -> StripeResult<StripeCustomer> {
        let mut st = self.state.lock().unwrap();
        st.calls.push(RecordedStripeCall {
            method: "customers.retrieve".to_owned(),
            target: Some(id.to_owned()),
            params: Value::Null,
            options: None,
        });
        st.customers.get(id).cloned().ok_or_else(|| {
            StripeApiError::with_code("resource_missing", format!("No such customer: {id}"))
        })
    }

    async fn customers_update(&self, id: &str, params: Value) -> StripeResult<StripeCustomer> {
        let mut st = self.state.lock().unwrap();
        st.calls.push(RecordedStripeCall {
            method: "customers.update".to_owned(),
            target: Some(id.to_owned()),
            params: params.clone(),
            options: None,
        });
        let cust = st.customers.get_mut(id).ok_or_else(|| {
            StripeApiError::with_code("resource_missing", format!("No such customer: {id}"))
        })?;
        if let Some(email) = params.get("email").and_then(Value::as_str) {
            cust.email = Some(email.to_owned());
        }
        if let Some(name) = params.get("name").and_then(Value::as_str) {
            cust.name = Some(name.to_owned());
        }
        if let Some(meta) = params.get("metadata") {
            for (k, v) in parse_metadata(Some(meta)) {
                cust.metadata.insert(k, v);
            }
        }
        Ok(cust.clone())
    }

    async fn customers_search(&self, query: &str, limit: u64) -> StripeResult<Vec<StripeCustomer>> {
        let mut st = self.state.lock().unwrap();
        st.calls.push(RecordedStripeCall {
            method: "customers.search".to_owned(),
            target: None,
            params: json!({ "query": query, "limit": limit }),
            options: None,
        });
        if st.fail_customer_search {
            return Err(StripeApiError::new("Search API unavailable"));
        }

        let mut results = Vec::new();
        for cust in st.customers.values() {
            if cust.deleted {
                continue;
            }
            let mut matched = true;
            if let Some(idx) = query.find("email:\"") {
                let rest = &query[idx + 7..];
                if let Some(end) = rest.find('"') {
                    let expected_email = rest[..end].replace("\\\"", "\"").replace("\\\\", "\\");
                    if cust.email.as_deref() != Some(expected_email.as_str()) {
                        matched = false;
                    }
                }
            }
            if query.contains("-metadata[\"customerType\"]:\"organization\"")
                && cust.metadata.get("customerType").map(String::as_str) == Some("organization")
            {
                matched = false;
            }
            if query.contains("metadata[\"customerType\"]:\"organization\"")
                && !query.contains("-metadata[\"customerType\"]:\"organization\"")
                && cust.metadata.get("customerType").map(String::as_str) != Some("organization")
            {
                matched = false;
            }
            if let Some(idx) = query.find("metadata[\"organizationId\"]:\"") {
                let rest = &query[idx + 28..];
                if let Some(end) = rest.find('"') {
                    let org_id = &rest[..end];
                    if cust.metadata.get("organizationId").map(String::as_str) != Some(org_id) {
                        matched = false;
                    }
                }
            }
            if matched {
                results.push(cust.clone());
                if results.len() >= limit as usize {
                    break;
                }
            }
        }
        Ok(results)
    }

    async fn customers_list(
        &self,
        email: Option<&str>,
        limit: u64,
    ) -> StripeResult<Vec<StripeCustomer>> {
        let mut st = self.state.lock().unwrap();
        st.calls.push(RecordedStripeCall {
            method: "customers.list".to_owned(),
            target: None,
            params: json!({ "email": email, "limit": limit }),
            options: None,
        });
        let results = st
            .customers
            .values()
            .filter(|c| !c.deleted && email.is_none_or(|e| c.email.as_deref() == Some(e)))
            .cloned()
            .collect();
        Ok(results)
    }

    async fn prices_list(
        &self,
        lookup_keys: &[String],
        _active: bool,
        limit: u64,
    ) -> StripeResult<Vec<StripePrice>> {
        let mut st = self.state.lock().unwrap();
        st.calls.push(RecordedStripeCall {
            method: "prices.list".to_owned(),
            target: None,
            params: json!({ "lookup_keys": lookup_keys, "limit": limit }),
            options: None,
        });
        let results: Vec<StripePrice> = st
            .prices
            .values()
            .filter(|p| {
                p.lookup_key
                    .as_ref()
                    .is_some_and(|lk| lookup_keys.contains(lk))
            })
            .take(limit as usize)
            .cloned()
            .collect();
        Ok(results)
    }

    async fn prices_retrieve(&self, id: &str) -> StripeResult<StripePrice> {
        let mut st = self.state.lock().unwrap();
        st.calls.push(RecordedStripeCall {
            method: "prices.retrieve".to_owned(),
            target: Some(id.to_owned()),
            params: Value::Null,
            options: None,
        });
        if let Some(price) = st.prices.get(id) {
            return Ok(price.clone());
        }
        Ok(StripePrice {
            id: id.to_owned(),
            lookup_key: None,
            recurring: Some(StripeRecurring {
                interval: Some("month".to_owned()),
                usage_type: Some("licensed".to_owned()),
            }),
        })
    }

    async fn checkout_sessions_create(&self, params: Value) -> StripeResult<StripeCheckoutSession> {
        self.checkout_sessions_create_with_options(params, None)
            .await
    }

    async fn checkout_sessions_create_with_options(
        &self,
        params: Value,
        options: Option<&StripeRequestOptions>,
    ) -> StripeResult<StripeCheckoutSession> {
        let mut st = self.state.lock().unwrap();
        st.calls.push(RecordedStripeCall {
            method: "checkout.sessions.create".to_owned(),
            target: None,
            params: params.clone(),
            options: options.cloned(),
        });
        if let Some(err) = st.fail_checkout_create.clone() {
            return Err(err);
        }
        let id = Self::next_id(&mut st, "cs_mock");
        let session = StripeCheckoutSession {
            id: id.clone(),
            url: Some(format!("https://checkout.stripe.com/pay/{id}")),
            mode: params
                .get("mode")
                .and_then(Value::as_str)
                .map(str::to_owned),
            status: Some("open".to_owned()),
            payment_status: Some("unpaid".to_owned()),
            customer: params
                .get("customer")
                .and_then(Value::as_str)
                .map(str::to_owned),
            subscription: None,
            client_reference_id: params
                .get("client_reference_id")
                .and_then(Value::as_str)
                .map(str::to_owned),
            metadata: parse_metadata(params.get("metadata")),
        };
        st.checkout_sessions.insert(id, session.clone());
        Ok(session)
    }

    async fn checkout_sessions_retrieve(&self, id: &str) -> StripeResult<StripeCheckoutSession> {
        let mut st = self.state.lock().unwrap();
        st.calls.push(RecordedStripeCall {
            method: "checkout.sessions.retrieve".to_owned(),
            target: Some(id.to_owned()),
            params: Value::Null,
            options: None,
        });
        st.checkout_sessions.get(id).cloned().ok_or_else(|| {
            StripeApiError::with_code(
                "resource_missing",
                format!("No such checkout session: {id}"),
            )
        })
    }

    async fn billing_portal_sessions_create(
        &self,
        params: Value,
    ) -> StripeResult<StripeBillingPortalSession> {
        let mut st = self.state.lock().unwrap();
        st.calls.push(RecordedStripeCall {
            method: "billingPortal.sessions.create".to_owned(),
            target: None,
            params,
            options: None,
        });
        if let Some(err) = st.fail_billing_portal.clone() {
            return Err(err);
        }
        let id = Self::next_id(&mut st, "bps_mock");
        Ok(StripeBillingPortalSession {
            url: format!("https://billing.stripe.com/session/{id}"),
            id,
        })
    }

    async fn subscriptions_retrieve(&self, id: &str) -> StripeResult<StripeSubscription> {
        let mut st = self.state.lock().unwrap();
        st.calls.push(RecordedStripeCall {
            method: "subscriptions.retrieve".to_owned(),
            target: Some(id.to_owned()),
            params: Value::Null,
            options: None,
        });
        if let Some(err) = st.fail_subscriptions_retrieve.clone() {
            return Err(err);
        }
        st.subscriptions.get(id).cloned().ok_or_else(|| {
            StripeApiError::with_code("resource_missing", format!("No such subscription: {id}"))
        })
    }

    async fn subscriptions_list(
        &self,
        customer: &str,
        status: Option<&str>,
        limit: u64,
    ) -> StripeResult<Vec<StripeSubscription>> {
        let mut st = self.state.lock().unwrap();
        st.calls.push(RecordedStripeCall {
            method: "subscriptions.list".to_owned(),
            target: Some(customer.to_owned()),
            params: json!({ "customer": customer, "status": status, "limit": limit }),
            options: None,
        });
        if let Some(err) = st.fail_subscriptions_list.clone() {
            return Err(err);
        }
        let results = st
            .subscriptions
            .values()
            .filter(|s| {
                s.customer == customer
                    && match status {
                        None | Some("all") => true,
                        Some(st_filter) => s.status == st_filter,
                    }
            })
            .cloned()
            .collect();
        Ok(results)
    }

    async fn subscriptions_update(
        &self,
        id: &str,
        params: Value,
    ) -> StripeResult<StripeSubscription> {
        let mut st = self.state.lock().unwrap();
        st.calls.push(RecordedStripeCall {
            method: "subscriptions.update".to_owned(),
            target: Some(id.to_owned()),
            params: params.clone(),
            options: None,
        });
        let sub = st.subscriptions.get_mut(id).ok_or_else(|| {
            StripeApiError::with_code("resource_missing", format!("No such subscription: {id}"))
        })?;
        if let Some(val) = params.get("cancel_at_period_end").and_then(Value::as_bool) {
            sub.cancel_at_period_end = val;
        }
        if let Some(val) = params.get("cancel_at") {
            if val.is_null() || val.as_str() == Some("") {
                sub.cancel_at = None;
            } else if let Some(ts) = val.as_i64() {
                sub.cancel_at = Some(ts);
            }
        }
        if let Some(items) = params.get("items").and_then(Value::as_array) {
            for item_upd in items {
                let item_id = item_upd.get("id").and_then(Value::as_str);
                let deleted = item_upd
                    .get("deleted")
                    .and_then(Value::as_bool)
                    .unwrap_or(false);
                if deleted {
                    if let Some(iid) = item_id {
                        sub.items.data.retain(|i| i.id != iid);
                    }
                    continue;
                }
                if let Some(iid) = item_id {
                    if let Some(existing) = sub.items.data.iter_mut().find(|i| i.id == iid) {
                        if let Some(price) = item_upd.get("price").and_then(Value::as_str) {
                            existing.price.id = price.to_owned();
                        }
                        if let Some(qty) = item_upd.get("quantity").and_then(Value::as_u64) {
                            existing.quantity = Some(qty);
                        }
                    }
                } else if let Some(price) = item_upd.get("price").and_then(Value::as_str) {
                    let qty = item_upd.get("quantity").and_then(Value::as_u64);
                    let now = chrono::Utc::now().timestamp();
                    sub.items.data.push(StripeSubscriptionItem {
                        id: format!("si_added_{}", sub.items.data.len() + 1),
                        price: StripePrice {
                            id: price.to_owned(),
                            lookup_key: None,
                            recurring: Some(StripeRecurring {
                                interval: Some("month".to_owned()),
                                usage_type: Some("licensed".to_owned()),
                            }),
                        },
                        quantity: qty,
                        current_period_start: now,
                        current_period_end: now + 30 * 86_400,
                    });
                }
            }
        }
        Ok(sub.clone())
    }

    async fn subscription_schedules_list(
        &self,
        customer: &str,
    ) -> StripeResult<Vec<StripeSubscriptionSchedule>> {
        let mut st = self.state.lock().unwrap();
        st.calls.push(RecordedStripeCall {
            method: "subscriptionSchedules.list".to_owned(),
            target: Some(customer.to_owned()),
            params: json!({ "customer": customer }),
            options: None,
        });
        if let Some(err) = st.fail_schedule_list.clone() {
            return Err(err);
        }
        let customer_sub_ids: Vec<String> = st
            .subscriptions
            .values()
            .filter(|s| s.customer == customer)
            .map(|s| s.id.clone())
            .collect();
        let results = st
            .schedules
            .values()
            .filter(|sched| {
                sched
                    .subscription_id()
                    .is_none_or(|sid| customer_sub_ids.iter().any(|id| id == sid))
            })
            .cloned()
            .collect();
        Ok(results)
    }

    async fn subscription_schedules_create(
        &self,
        params: Value,
    ) -> StripeResult<StripeSubscriptionSchedule> {
        let mut st = self.state.lock().unwrap();
        st.calls.push(RecordedStripeCall {
            method: "subscriptionSchedules.create".to_owned(),
            target: None,
            params: params.clone(),
            options: None,
        });
        let id = Self::next_id(&mut st, "sub_sched_mock");
        let now = chrono::Utc::now().timestamp();
        let from_sub = params
            .get("from_subscription")
            .and_then(Value::as_str)
            .map(str::to_owned);
        let phase_items = from_sub
            .as_deref()
            .and_then(|sid| st.subscriptions.get(sid))
            .map(|sub| {
                sub.items
                    .data
                    .iter()
                    .map(|item| StripeSchedulePhaseItem {
                        price: Value::String(item.price.id.clone()),
                        quantity: item.quantity,
                    })
                    .collect::<Vec<_>>()
            })
            .unwrap_or_else(|| {
                vec![StripeSchedulePhaseItem {
                    price: Value::String("price_mock".to_owned()),
                    quantity: Some(1),
                }]
            });
        let (start_date, end_date) = from_sub
            .as_deref()
            .and_then(|sid| st.subscriptions.get(sid))
            .and_then(|sub| sub.items.data.first())
            .map(|item| (item.current_period_start, item.current_period_end))
            .unwrap_or((now, now + 30 * 86_400));

        let schedule = StripeSubscriptionSchedule {
            id: id.clone(),
            status: "active".to_owned(),
            subscription: from_sub.clone().map(Value::String),
            metadata: StripeMetadata::new(),
            phases: vec![StripeSchedulePhase {
                start_date,
                end_date: Some(end_date),
                items: phase_items,
            }],
        };
        if let Some(ref sid) = from_sub
            && let Some(sub) = st.subscriptions.get_mut(sid)
        {
            sub.schedule = Some(StripeScheduleRef::Id(id.clone()));
        }
        st.schedules.insert(id, schedule.clone());
        Ok(schedule)
    }

    async fn subscription_schedules_retrieve(
        &self,
        id: &str,
    ) -> StripeResult<StripeSubscriptionSchedule> {
        let mut st = self.state.lock().unwrap();
        st.calls.push(RecordedStripeCall {
            method: "subscriptionSchedules.retrieve".to_owned(),
            target: Some(id.to_owned()),
            params: Value::Null,
            options: None,
        });
        st.schedules.get(id).cloned().ok_or_else(|| {
            StripeApiError::with_code("resource_missing", format!("No such schedule: {id}"))
        })
    }

    async fn subscription_schedules_update(
        &self,
        id: &str,
        params: Value,
    ) -> StripeResult<StripeSubscriptionSchedule> {
        let mut st = self.state.lock().unwrap();
        st.calls.push(RecordedStripeCall {
            method: "subscriptionSchedules.update".to_owned(),
            target: Some(id.to_owned()),
            params: params.clone(),
            options: None,
        });
        let sched = st.schedules.get_mut(id).ok_or_else(|| {
            StripeApiError::with_code("resource_missing", format!("No such schedule: {id}"))
        })?;
        if let Some(meta) = params.get("metadata") {
            sched.metadata = parse_metadata(Some(meta));
        }
        if let Some(phases_val) = params.get("phases")
            && let Ok(phases) =
                serde_json::from_value::<Vec<StripeSchedulePhase>>(phases_val.clone())
        {
            sched.phases = phases;
        }
        Ok(sched.clone())
    }

    async fn subscription_schedules_release(
        &self,
        id: &str,
    ) -> StripeResult<StripeSubscriptionSchedule> {
        let mut st = self.state.lock().unwrap();
        st.calls.push(RecordedStripeCall {
            method: "subscriptionSchedules.release".to_owned(),
            target: Some(id.to_owned()),
            params: Value::Null,
            options: None,
        });
        if let Some(err) = st.fail_schedule_release.clone() {
            return Err(err);
        }
        let sub_id = {
            let sched = st.schedules.get_mut(id).ok_or_else(|| {
                StripeApiError::with_code("resource_missing", format!("No such schedule: {id}"))
            })?;
            sched.status = "released".to_owned();
            sched.subscription_id().map(str::to_owned)
        };
        if let Some(sid) = sub_id
            && let Some(sub) = st.subscriptions.get_mut(&sid)
        {
            sub.schedule = None;
        }
        Ok(st.schedules.get(id).cloned().unwrap())
    }
}
