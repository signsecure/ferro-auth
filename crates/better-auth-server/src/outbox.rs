//! In-memory message outbox for capturing verification emails, OTPs, magic links,
//! password reset links, and organization invitations in test and local modes.

use std::sync::{Arc, Mutex};

use chrono::{DateTime, Utc};
use serde::{Deserialize, Serialize};
use serde_json::Value;

/// A single outbound notification captured by the server's delivery callbacks.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
#[serde(rename_all = "camelCase")]
pub struct OutboxMessage {
    /// Message kind (e.g. `"verification"`, `"reset-password"`, `"two-factor-otp"`,
    /// `"email-otp"`, `"magic-link"`, `"phone-otp"`, `"org-invitation"`).
    pub kind: String,
    /// Recipient address or phone number.
    pub to: String,
    /// Optional verification / action URL.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub url: Option<String>,
    /// Optional token or invitation ID.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub token: Option<String>,
    /// Optional one-time password code.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub otp: Option<String>,
    /// Optional structured metadata (e.g. `{ "type": ... }` or `{ "organizationId", "role" }`).
    #[serde(skip_serializing_if = "Option::is_none")]
    pub extra: Option<Value>,
    /// UTC timestamp when the message was recorded.
    pub created_at: DateTime<Utc>,
}

impl OutboxMessage {
    /// Creates a new outbox message stamped with the current UTC time.
    #[must_use]
    pub fn new(kind: impl Into<String>, to: impl Into<String>) -> Self {
        Self {
            kind: kind.into(),
            to: to.into(),
            url: None,
            token: None,
            otp: None,
            extra: None,
            created_at: Utc::now(),
        }
    }

    /// Attaches a URL to this message.
    #[must_use]
    pub fn with_url(mut self, url: Option<String>) -> Self {
        self.url = url;
        self
    }

    /// Attaches a token to this message.
    #[must_use]
    pub fn with_token(mut self, token: Option<String>) -> Self {
        self.token = token;
        self
    }

    /// Attaches an OTP code to this message.
    #[must_use]
    pub fn with_otp(mut self, otp: Option<String>) -> Self {
        self.otp = otp;
        self
    }

    /// Attaches arbitrary structured metadata to this message.
    #[must_use]
    pub fn with_extra(mut self, extra: Value) -> Self {
        self.extra = Some(extra);
        self
    }
}

/// Thread-safe, cheaply cloneable outbox recording outbound messages.
#[derive(Debug, Clone, Default)]
pub struct Outbox {
    messages: Arc<Mutex<Vec<OutboxMessage>>>,
}

impl Outbox {
    /// Creates an empty outbox.
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }

    /// Appends a message to the outbox.
    pub fn push(&self, message: OutboxMessage) {
        let mut guard = self
            .messages
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        guard.push(message);
    }

    /// Returns a snapshot of all recorded messages in insertion order.
    #[must_use]
    pub fn list(&self) -> Vec<OutboxMessage> {
        let guard = self
            .messages
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        guard.clone()
    }

    /// Removes all messages from the outbox.
    pub fn clear(&self) {
        let mut guard = self
            .messages
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        guard.clear();
    }
}
