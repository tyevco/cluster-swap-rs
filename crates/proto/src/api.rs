//! Requests, responses and the SSE event stream between the controller and
//! the agent / CLI.
//!
//! - `GET  /v1/stream?pod=<name>`: SSE, one [`LeaseEvent`] per `data:` line
//!   (event name `lease`), sent at connect and on every change.
//! - `POST /v1/pods/{pod}/rotate`: [`RotateRequest`] -> [`LeaseResponse`]
//! - `POST /v1/pods/{pod}/use`: [`UseRequest`] -> [`LeaseResponse`]
//! - `POST /v1/accounts/{uuid}/sync-token`: [`SyncTokenRequest`] -> [`SyncTokenResponse`]
//! - `GET  /v1/status`: [`crate::ClusterStatus`]
//!
//! Errors are `{"error": "..."}` with a 4xx/5xx status ([`ErrorBody`]).

use chrono::{DateTime, Utc};
use serde::{Deserialize, Serialize};

use crate::PodLease;

/// SSE event name for [`LeaseEvent`].
pub const LEASE_EVENT: &str = "lease";

/// What a pod should be using now.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "type", rename_all = "snake_case")]
pub enum LeaseEvent {
    /// Write these files. Sent again whenever the token is refreshed.
    Assigned {
        slot_name: String,
        account_uuid: String,
        is_fallback: bool,
        /// Content of `.credentials.json`.
        credentials_json: String,
        /// The `oauthAccount` object for the global config.
        oauth_account_json: String,
    },
    /// No account is available for this pod (all cooling down or unhealthy).
    /// The agent leaves the current files alone.
    Unassigned { reason: String },
}

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct RotateRequest {
    /// The account the pod saw rate-limited. Defaults to the pod's lease; a
    /// stale value (the pod already moved) does not cool the new account.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub current_account_uuid: Option<String>,
    /// When the limit resets. Defaults to the controller's cooldown.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub reset_at: Option<DateTime<Utc>>,
    /// `rate_limit` (cool the account cluster-wide) or `manual` (just move).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub reason: Option<String>,
}

pub const REASON_RATE_LIMIT: &str = "rate_limit";
pub const REASON_MANUAL: &str = "manual";

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct UseRequest {
    pub slot_name: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct LeaseResponse {
    /// `None` when no account was available.
    pub lease: Option<PodLease>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SyncTokenRequest {
    pub credentials_json: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SyncTokenResponse {
    /// The controller took the token (it was newer than the stored one).
    pub adopted: bool,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ErrorBody {
    pub error: String,
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn lease_event_is_tagged() {
        let e = LeaseEvent::Unassigned { reason: "x".into() };
        assert_eq!(
            serde_json::to_string(&e).unwrap(),
            r#"{"type":"unassigned","reason":"x"}"#
        );
        let r: RotateRequest = serde_json::from_str("{}").unwrap();
        assert_eq!(r, RotateRequest::default());
    }
}
