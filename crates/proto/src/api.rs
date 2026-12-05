//! Requests, responses and the SSE event stream between the controller and
//! the agent / CLI.
//!
//! - `GET  /v1/stream?pod=<name>`: SSE, one [`LeaseEvent`] per `data:` line
//!   (event name `lease`), sent at connect and on every change.
//! - `POST /v1/pods/{pod}/rotate`: [`RotateRequest`] -> [`LeaseResponse`]
//! - `POST /v1/pods/{pod}/use`: [`UseRequest`] -> [`LeaseResponse`]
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
        /// Content of `.credentials.json`, without `claudeAiOauth.refreshToken`:
        /// only the controller refreshes.
        credentials_json: String,
        /// The `oauthAccount` object for the global config.
        oauth_account_json: String,
    },
    /// No account is available for this pod (all cooling down or unhealthy).
    /// The agent leaves the current files alone, unless `revoke` is set: the
    /// lease was taken back because the pod may no longer hold that account
    /// (an owner changed), and the agent removes the credential it has.
    Unassigned {
        reason: String,
        #[serde(default, skip_serializing_if = "std::ops::Not::not")]
        revoke: bool,
    },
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
pub struct ErrorBody {
    pub error: String,
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn lease_event_is_tagged() {
        let e = LeaseEvent::Unassigned {
            reason: "x".into(),
            revoke: false,
        };
        assert_eq!(
            serde_json::to_string(&e).unwrap(),
            r#"{"type":"unassigned","reason":"x"}"#
        );
        let r: LeaseEvent =
            serde_json::from_str(r#"{"type":"unassigned","reason":"x","revoke":true}"#).unwrap();
        assert_eq!(
            r,
            LeaseEvent::Unassigned {
                reason: "x".into(),
                revoke: true
            }
        );
        let r: RotateRequest = serde_json::from_str("{}").unwrap();
        assert_eq!(r, RotateRequest::default());
    }
}
