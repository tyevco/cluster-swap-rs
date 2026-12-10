//! Account and lease views, and the parsing of Claude Code's credential and
//! `oauthAccount` JSON.
//!
//! A credential is `~/.claude/.credentials.json`'s content:
//! `{"claudeAiOauth": {"accessToken", "refreshToken", "expiresAt" (epoch ms), ...}}`.
//! An `oauthAccount` is the object Claude Code keeps under that key in its
//! global config; `accountUuid` is the account's stable identity.

use chrono::{DateTime, TimeZone, Utc};
use serde::{Deserialize, Serialize};
use serde_json::Value;

/// One account in the pool as `status` shows it. Never carries a token.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct AccountStatus {
    pub slot_name: String,
    pub account_uuid: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub email: Option<String>,
    pub priority: i32,
    pub is_fallback: bool,
    pub max_pods: u32,
    pub active_pods: u32,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub cooldown_until: Option<DateTime<Utc>>,
    /// The token is usable: not failed a refresh with a permanent error.
    pub token_healthy: bool,
    /// Access-token expiry (`claudeAiOauth.expiresAt`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub token_expires_at: Option<DateTime<Utc>>,
    /// Eligible for a new lease right now.
    pub available: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub last_error: Option<String>,
    /// Owner slug (the Secret's `cluster-swap.dev/owner-slug` label): leased
    /// only to that owner's pods. Shown in the operator's view only.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub owner: Option<String>,
    /// Usage of the 5-hour and weekly windows, percent, as last read.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub five_hour_pct: Option<u8>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub seven_day_pct: Option<u8>,
    /// At or over a near-limit threshold: picked last, pods moved off it.
    #[serde(default)]
    pub near_limit: bool,
}

/// A pod's current assignment.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PodLease {
    pub pod: String,
    pub slot_name: String,
    pub account_uuid: String,
    pub is_fallback: bool,
    /// Set by `cswap use`: kept through rebalancing, moved only by a cooldown.
    pub pinned: bool,
    pub assigned_at: DateTime<Utc>,
}

/// `GET /v1/status`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ClusterStatus {
    pub generated_at: DateTime<Utc>,
    pub accounts: Vec<AccountStatus>,
    pub leases: Vec<PodLease>,
    /// Pods known to the controller without an account (all exhausted).
    pub unassigned_pods: Vec<String>,
    /// At least one pod is on a fallback account.
    pub fallback_active: bool,
    /// Pool-wide counts. A worker pod's view of `status` carries only its own
    /// account and lease, and these counts for the rest.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub pool: Option<PoolSummary>,
}

/// Aggregate health of the pool: counts only, no account or pod names.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct PoolSummary {
    pub accounts: u32,
    /// Eligible for a new lease right now.
    pub available: u32,
    pub cooling: u32,
    pub unhealthy: u32,
    pub pods_leased: u32,
    /// Pods waiting for an account.
    pub pods_waiting: u32,
}

/// `accountUuid` of an `oauthAccount` object, when present and non-empty.
pub fn account_uuid(oauth_account_json: &str) -> Option<String> {
    let v: Value = serde_json::from_str(oauth_account_json).ok()?;
    let uuid = v.get("accountUuid")?.as_str()?.trim();
    (!uuid.is_empty()).then(|| uuid.to_owned())
}

/// `emailAddress` of an `oauthAccount` object.
pub fn account_email(oauth_account_json: &str) -> Option<String> {
    let v: Value = serde_json::from_str(oauth_account_json).ok()?;
    Some(v.get("emailAddress")?.as_str()?.to_owned())
}

/// `claudeAiOauth.expiresAt` (epoch milliseconds) of a credential.
pub fn token_expires_at(credentials_json: &str) -> Option<DateTime<Utc>> {
    let v: Value = serde_json::from_str(credentials_json).ok()?;
    let ms = v.get("claudeAiOauth")?.get("expiresAt")?.as_f64()?;
    if !ms.is_finite() || ms <= 0.0 {
        return None;
    }
    Utc.timestamp_millis_opt(ms as i64).single()
}

/// Whether a credential has the shape Claude Code needs: an OAuth object with
/// an access token. Guards every write and every Secret patch.
pub fn is_usable_credential(credentials_json: &str) -> bool {
    let Ok(v) = serde_json::from_str::<Value>(credentials_json) else {
        return false;
    };
    v.get("claudeAiOauth")
        .and_then(|o| o.get("accessToken"))
        .and_then(Value::as_str)
        .is_some_and(|t| !t.is_empty())
}

/// A credential as a pod receives it: `claudeAiOauth.refreshToken` (and its
/// expiry) removed, everything else kept. Claude Code runs on the access
/// token alone; the controller pushes a fresh one before it expires.
pub fn without_refresh_token(credentials_json: &str) -> String {
    let Ok(mut v) = serde_json::from_str::<Value>(credentials_json) else {
        // Never pass through what cannot be inspected.
        return "{}".into();
    };
    if let Some(o) = v.get_mut("claudeAiOauth").and_then(Value::as_object_mut) {
        o.remove("refreshToken");
        o.remove("refreshTokenExpiresAt");
    }
    v.to_string()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn uuid_and_email() {
        let a = r#"{"accountUuid":" 1234-ab ","emailAddress":"a@example.com"}"#;
        assert_eq!(account_uuid(a).as_deref(), Some("1234-ab"));
        assert_eq!(account_email(a).as_deref(), Some("a@example.com"));
        assert_eq!(account_uuid(r#"{"accountUuid":""}"#), None);
        assert_eq!(account_uuid("not json"), None);
        assert_eq!(account_uuid("{}"), None);
    }

    #[test]
    fn refresh_token_is_stripped() {
        let c = r#"{"claudeAiOauth":{"accessToken":"a","refreshToken":"r","refreshTokenExpiresAt":1,"expiresAt":5,"scopes":["user:inference"]},"mcpOAuth":{"x":1}}"#;
        let out = without_refresh_token(c);
        assert!(!out.contains("refresh"), "{out}");
        assert!(is_usable_credential(&out));
        assert_eq!(token_expires_at(&out), token_expires_at(c));
        assert!(out.contains("mcpOAuth") && out.contains("user:inference"));
        assert_eq!(without_refresh_token("not json"), "{}");
    }

    #[test]
    fn expiry() {
        let c = r#"{"claudeAiOauth":{"accessToken":"x","expiresAt":1700000000000}}"#;
        assert_eq!(token_expires_at(c).unwrap().timestamp(), 1_700_000_000);
        assert!(is_usable_credential(c));
        assert!(!is_usable_credential(
            r#"{"claudeAiOauth":{"accessToken":""}}"#
        ));
        assert!(!is_usable_credential("{}"));
        assert_eq!(token_expires_at(r#"{"claudeAiOauth":{}}"#), None);
    }

    #[test]
    fn status_round_trip() {
        let s = ClusterStatus {
            generated_at: Utc.timestamp_opt(1, 0).unwrap(),
            accounts: vec![AccountStatus {
                slot_name: "a".into(),
                account_uuid: "u".into(),
                email: None,
                priority: 10,
                is_fallback: false,
                max_pods: 1,
                active_pods: 0,
                cooldown_until: None,
                token_healthy: true,
                token_expires_at: None,
                available: true,
                last_error: None,
                owner: None,

                five_hour_pct: None,

                seven_day_pct: None,

                near_limit: false,
            }],
            leases: vec![],
            unassigned_pods: vec!["p".into()],
            fallback_active: false,
            pool: None,
        };
        let text = serde_json::to_string(&s).unwrap();
        assert!(!text.contains("email"));
        assert_eq!(serde_json::from_str::<ClusterStatus>(&text).unwrap(), s);
    }
}
