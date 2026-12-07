//! Kubernetes inputs: account Secrets and worker pods, each through a
//! `kube::runtime::watcher`, folded into the shared [`State`].
//!
//! Pods are only processed once the Secrets have been listed, so a lease
//! recorded on a pod's `active-account` annotation can be matched to its slot
//! after a controller restart (pods keep their account across restarts).

use std::collections::BTreeSet;
use std::sync::Arc;

use chrono::{DateTime, Utc};
use cluster_swap_proto::{self as proto, keys};
use futures::{StreamExt, TryStreamExt};
use k8s_openapi::api::core::v1::{Pod, Secret};
use kube::runtime::WatchStreamExt;
use kube::runtime::watcher::{self, Event};
use kube::{Api, ResourceExt};
use tokio::sync::watch;

use crate::lease_manager::Account;
use crate::state::Shared;

/// Parse one account Secret. Errors name what is missing; tokens never
/// appear in them.
pub fn parse_secret(s: &Secret, default_max_pods: u32) -> Result<Account, String> {
    let name = s.name_any();
    let ann = s.annotations();
    let get = |k: &str| ann.get(k).map(|v| v.trim()).filter(|v| !v.is_empty());
    let data = s.data.as_ref().ok_or("no data")?;
    let text = |k: &str| -> Result<String, String> {
        let bytes = data.get(k).ok_or_else(|| format!("missing data key {k}"))?;
        String::from_utf8(bytes.0.clone()).map_err(|_| format!("{k} is not UTF-8"))
    };
    let credentials_json = text(keys::CREDENTIALS_KEY)?;
    let oauth_account_json = text(keys::OAUTH_ACCOUNT_KEY)?;
    if !proto::is_usable_credential(&credentials_json) {
        return Err(format!(
            "{} has no claudeAiOauth.accessToken",
            keys::CREDENTIALS_KEY
        ));
    }
    let account_uuid = proto::account_uuid(&oauth_account_json)
        .ok_or_else(|| format!("{} has no accountUuid", keys::OAUTH_ACCOUNT_KEY))?;
    let priority = match get(keys::PRIORITY) {
        Some(v) => v
            .parse()
            .map_err(|_| format!("bad {}: {v:?}", keys::PRIORITY))?,
        None => 100,
    };
    let max_pods = match get(keys::MAX_PODS) {
        Some(v) => v
            .parse()
            .map_err(|_| format!("bad {}: {v:?}", keys::MAX_PODS))?,
        None => default_max_pods,
    };
    let owner = s
        .labels()
        .get(keys::ACCOUNT_OWNER_LABEL)
        .map(|v| v.trim())
        .filter(|v| !v.is_empty())
        .map(str::to_owned);
    let cooldown_until = get(keys::COOLDOWN_UNTIL)
        .and_then(|v| DateTime::parse_from_rfc3339(v).ok())
        .map(|t| t.with_timezone(&Utc));
    Ok(Account {
        slot_name: get(keys::SLOT_NAME).map_or_else(|| name.clone(), str::to_owned),
        secret_name: name,
        email: proto::account_email(&oauth_account_json),
        priority,
        is_fallback: get(keys::IS_FALLBACK).is_some_and(|v| v.eq_ignore_ascii_case("true")),
        max_pods,
        cooldown_until,
        // Health is learned by refreshing; a restart starts optimistic.
        token_healthy: true,
        last_error: get(keys::LAST_ERROR).map(str::to_owned),
        token_expires_at: proto::token_expires_at(&credentials_json),
        owner,
        account_uuid,
        credentials_json,
        oauth_account_json,
    })
}

fn apply_secret(shared: &Shared, s: &Secret) {
    let mut st = shared.lock();
    match parse_secret(s, shared.cfg.default_max_pods) {
        Ok(a) => {
            let (secret, slot, uuid) = (
                a.secret_name.clone(),
                a.slot_name.clone(),
                a.account_uuid.clone(),
            );
            let active = st.merge_account(a);
            if let Some(other) = st.leases.owner_conflict(&uuid) {
                let other = if active { other } else { "" }.to_owned();
                tracing::error!(
                    secret,
                    slot,
                    other,
                    "secrets with different owners carry the same accountUuid; \
                     the account is leased to nobody until one is removed or relabelled"
                );
            } else if !active {
                tracing::warn!(
                    secret,
                    slot,
                    "secret duplicates another secret's accountUuid; set aside"
                );
            }
        }
        Err(e) => {
            tracing::warn!(secret = s.name_any(), error = e, "ignoring account secret");
            st.leases.remove_secret(&s.name_any());
        }
    }
}

pub async fn watch_secrets(shared: Arc<Shared>, client: kube::Client, ready: watch::Sender<bool>) {
    let api: Api<Secret> = Api::namespaced(client, &shared.namespace);
    let cfg = watcher::Config::default().labels(&shared.cfg.account_selector);
    let mut stream = watcher::watcher(api, cfg).default_backoff().boxed();
    let mut seen = BTreeSet::new();
    loop {
        let ev = match stream.try_next().await {
            Ok(Some(ev)) => ev,
            Ok(None) => break,
            Err(e) => {
                tracing::warn!(error = %e, "secret watch error");
                continue;
            }
        };
        match ev {
            Event::Init => seen.clear(),
            Event::InitApply(s) => {
                seen.insert(s.name_any());
                apply_secret(&shared, &s);
            }
            Event::InitDone => {
                shared.lock().leases.retain_secrets(&seen);
                let n = shared.lock().leases.accounts().count();
                tracing::info!(accounts = n, "account secrets listed");
                let _ = ready.send(true);
                shared.reconcile_now().await;
            }
            Event::Apply(s) => {
                apply_secret(&shared, &s);
                shared.reconcile_now().await;
            }
            Event::Delete(s) => {
                shared.lock().leases.remove_secret(&s.name_any());
                shared.reconcile_now().await;
            }
        }
    }
}

/// A pod that will run no more Claude sessions: terminating or finished.
fn pod_gone(p: &Pod) -> bool {
    p.metadata.deletion_timestamp.is_some()
        || p.status
            .as_ref()
            .and_then(|s| s.phase.as_deref())
            .is_some_and(|ph| ph == "Succeeded" || ph == "Failed")
}

/// The pod's owner slug: its `label` value, trimmed; empty is unowned.
pub fn pod_owner(p: &Pod, label: &str) -> Option<String> {
    p.labels()
        .get(label)
        .map(|v| v.trim())
        .filter(|v| !v.is_empty())
        .map(str::to_owned)
}

/// The owner the pod is leased for: `pool.<pool>` for a lane 2 pool's pod
/// (its `pool_label`, when that is set and not empty), else [`pod_owner`].
/// A pool pod never counts as a person's, whatever owner label it carries.
pub fn lease_owner(p: &Pod, owner_label: &str, pool_label: &str) -> Option<String> {
    if !pool_label.is_empty()
        && let Some(pool) = pod_owner(p, pool_label)
    {
        return Some(format!("{}{pool}", keys::POOL_OWNER_PREFIX));
    }
    pod_owner(p, owner_label)
}

fn apply_pod(shared: &Shared, p: &Pod) {
    let name = p.name_any();
    let mut st = shared.lock();
    if pod_gone(p) {
        st.watched_pods.remove(&name);
        st.drop_pod_if_gone(&name);
        return;
    }
    let ann = p.annotations();
    let slot = ann
        .get(keys::ACTIVE_ACCOUNT)
        .filter(|s| !s.is_empty())
        .cloned();
    let healthy = ann.get(keys::ACCOUNT_HEALTHY).cloned().unwrap_or_default();
    let owner = lease_owner(p, &shared.cfg.pod_owner_label, &shared.cfg.pod_pool_label);
    st.watched_pods.insert(name.clone());
    st.leases.register_owned_pod(&name, owner.as_deref());
    if let Some(slot) = &slot {
        st.leases.restore_lease(&name, slot, Utc::now());
    }
    st.annotated.entry(name).or_insert((slot, healthy));
}

pub async fn watch_pods(
    shared: Arc<Shared>,
    client: kube::Client,
    mut ready: watch::Receiver<bool>,
) {
    let _ = ready.wait_for(|r| *r).await;
    let api: Api<Pod> = Api::namespaced(client, &shared.namespace);
    let cfg = watcher::Config::default().labels(&shared.cfg.pod_selector);
    let mut stream = watcher::watcher(api, cfg).default_backoff().boxed();
    let mut seen = BTreeSet::new();
    loop {
        let ev = match stream.try_next().await {
            Ok(Some(ev)) => ev,
            Ok(None) => break,
            Err(e) => {
                tracing::warn!(error = %e, "pod watch error");
                continue;
            }
        };
        match ev {
            Event::Init => seen.clear(),
            Event::InitApply(p) => {
                seen.insert(p.name_any());
                apply_pod(&shared, &p);
            }
            Event::InitDone => {
                {
                    let mut st = shared.lock();
                    let gone: Vec<String> = st.watched_pods.difference(&seen).cloned().collect();
                    for pod in gone {
                        st.watched_pods.remove(&pod);
                        st.drop_pod_if_gone(&pod);
                    }
                    tracing::info!(pods = st.watched_pods.len(), "worker pods listed");
                }
                shared.reconcile_now().await;
            }
            Event::Apply(p) => {
                apply_pod(&shared, &p);
                shared.reconcile_now().await;
            }
            Event::Delete(p) => {
                {
                    let mut st = shared.lock();
                    st.watched_pods.remove(&p.name_any());
                    st.drop_pod_if_gone(&p.name_any());
                }
                shared.reconcile_now().await;
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use k8s_openapi::ByteString;
    use std::collections::BTreeMap;

    fn secret(ann: &[(&str, &str)], creds: &str, acct: &str) -> Secret {
        let mut s = Secret::default();
        s.metadata.name = Some("claude-account-1".into());
        s.metadata.annotations = Some(
            ann.iter()
                .map(|(k, v)| (k.to_string(), v.to_string()))
                .collect(),
        );
        let mut data = BTreeMap::new();
        data.insert(
            keys::CREDENTIALS_KEY.into(),
            ByteString(creds.as_bytes().to_vec()),
        );
        data.insert(
            keys::OAUTH_ACCOUNT_KEY.into(),
            ByteString(acct.as_bytes().to_vec()),
        );
        s.data = Some(data);
        s
    }

    const CREDS: &str =
        r#"{"claudeAiOauth":{"accessToken":"a","refreshToken":"r","expiresAt":1800000000000}}"#;
    const ACCT: &str = r#"{"accountUuid":"u-1","emailAddress":"x@example.com"}"#;

    #[test]
    fn parses_annotations_and_defaults() {
        let s = secret(
            &[
                (keys::SLOT_NAME, "acct-primary-1"),
                (keys::PRIORITY, "10"),
                (keys::IS_FALLBACK, "True"),
                (keys::COOLDOWN_UNTIL, "2027-01-01T00:00:00Z"),
                (keys::LAST_ERROR, ""),
            ],
            CREDS,
            ACCT,
        );
        let a = parse_secret(&s, 1).unwrap();
        assert_eq!(a.slot_name, "acct-primary-1");
        assert_eq!(a.account_uuid, "u-1");
        assert_eq!(a.priority, 10);
        assert!(a.is_fallback);
        assert_eq!(a.max_pods, 1);
        assert_eq!(
            a.cooldown_until.unwrap().to_rfc3339(),
            "2027-01-01T00:00:00+00:00"
        );
        assert_eq!(a.last_error, None);
        assert_eq!(a.token_expires_at.unwrap().timestamp(), 1_800_000_000);

        let a = parse_secret(&secret(&[], CREDS, ACCT), 3).unwrap();
        assert_eq!(a.slot_name, "claude-account-1");
        assert_eq!(a.priority, 100);
        assert_eq!(a.max_pods, 3);
        assert!(!a.is_fallback);
    }

    #[test]
    fn reads_owner_labels() {
        let mut s = secret(&[], CREDS, ACCT);
        assert_eq!(parse_secret(&s, 1).unwrap().owner, None);
        s.metadata.labels = Some(
            [(keys::ACCOUNT_OWNER_LABEL.to_string(), " alice ".to_string())]
                .into_iter()
                .collect(),
        );
        assert_eq!(parse_secret(&s, 1).unwrap().owner.as_deref(), Some("alice"));
        // An owner annotation (not a label) does not count.
        let s = secret(&[(keys::ACCOUNT_OWNER_LABEL, "alice")], CREDS, ACCT);
        assert_eq!(parse_secret(&s, 1).unwrap().owner, None);

        let mut p = Pod::default();
        assert_eq!(pod_owner(&p, keys::POD_OWNER_LABEL), None);
        p.metadata.labels = Some(
            [(keys::POD_OWNER_LABEL.to_string(), "bob".to_string())]
                .into_iter()
                .collect(),
        );
        assert_eq!(pod_owner(&p, keys::POD_OWNER_LABEL).as_deref(), Some("bob"));
        assert_eq!(pod_owner(&p, "example.com/owner"), None);
        p.metadata.labels = Some(
            [(keys::POD_OWNER_LABEL.to_string(), String::new())]
                .into_iter()
                .collect(),
        );
        assert_eq!(pod_owner(&p, keys::POD_OWNER_LABEL), None);
    }

    #[test]
    fn a_pool_pod_is_leased_as_its_pool() {
        let pod = |labels: &[(&str, &str)]| {
            let mut p = Pod::default();
            p.metadata.labels = Some(
                labels
                    .iter()
                    .map(|(k, v)| (k.to_string(), v.to_string()))
                    .collect(),
            );
            p
        };
        let (o, l) = (keys::POD_OWNER_LABEL, keys::POD_POOL_LABEL);
        assert_eq!(
            lease_owner(&pod(&[(l, "agent-review")]), o, l).as_deref(),
            Some("pool.agent-review")
        );
        // never a person's, whatever owner label it carries
        assert_eq!(
            lease_owner(&pod(&[(l, "review"), (o, "alice")]), o, l).as_deref(),
            Some("pool.review")
        );
        assert_eq!(
            lease_owner(&pod(&[(o, "alice")]), o, l).as_deref(),
            Some("alice")
        );
        assert_eq!(
            lease_owner(&pod(&[(l, " "), (o, "bob")]), o, l).as_deref(),
            Some("bob")
        );
        assert_eq!(lease_owner(&pod(&[]), o, l), None);
        // pools not told apart: the pool label is ignored
        assert_eq!(lease_owner(&pod(&[(l, "review")]), o, ""), None);
    }

    #[test]
    fn rejects_incomplete_secrets() {
        assert!(
            parse_secret(&secret(&[], "{}", ACCT), 1)
                .unwrap_err()
                .contains("accessToken")
        );
        assert!(
            parse_secret(&secret(&[], CREDS, "{}"), 1)
                .unwrap_err()
                .contains("accountUuid")
        );
        let e = parse_secret(&secret(&[(keys::PRIORITY, "high")], CREDS, ACCT), 1).unwrap_err();
        assert!(e.contains("priority"));
        assert!(!e.contains("refreshToken"));
    }
}
