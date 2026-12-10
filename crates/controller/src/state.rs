//! The controller's shared state and the one path every change takes:
//! mutate the [`LeaseManager`] under the lock, then [`Shared::publish`] the
//! result (SSE wake-ups, pod annotations, Secret annotations).
//!
//! The lock is a `std::sync::Mutex` and is never held across an `.await`;
//! Kubernetes writes run after it is released, from what was decided under it.

use std::collections::{BTreeMap, BTreeSet, HashMap, HashSet, VecDeque};
use std::sync::{Arc, Mutex, MutexGuard};

use chrono::{DateTime, Utc};
use cluster_k8s_auth::Verifier;
use cluster_swap_proto::{LeaseEvent, keys};
use k8s_openapi::api::core::v1::{Pod, Secret};
use kube::Api;
use kube::api::{Patch, PatchParams};
use serde_json::{Value, json};
use tokio::sync::broadcast;

use crate::config::Config;
use crate::lease_manager::{Account, Change, LeaseManager};

/// Broadcast payload: the pod whose [`LeaseEvent`] should be re-sent.
pub type Wake = String;

#[derive(Debug, Default)]
pub struct State {
    pub leases: LeaseManager,
    /// Pods the watcher reported (real pods, annotatable).
    pub watched_pods: BTreeSet<String>,
    /// Open SSE streams per pod; an agent outside the selector still holds a
    /// lease while connected.
    pub connected: HashMap<String, usize>,
    /// Annotations last written (or read) per pod: (active-account, healthy).
    pub annotated: HashMap<String, (Option<String>, String)>,
    /// Accounts with a refresh in flight (the single-writer guard).
    pub refreshing: HashSet<String>,
    /// Earliest next refresh attempt per account after a transient failure.
    pub retry_after: HashMap<String, DateTime<Utc>>,
    /// Secrets whose credential patch failed; the tick re-sends the
    /// in-memory credential (the Secret's copy may hold a spent token).
    pub dirty_secrets: HashSet<String>,
    /// Rate-limit reports per worker pod.
    pub reports: Throttle,
    /// Self-requested moves per worker pod.
    pub moves: Throttle,
}

/// Per-pod event limiter: at most `per_hour` events in any hour, and at
/// least `min_interval` between two.
#[derive(Debug, Default)]
pub struct Throttle {
    seen: HashMap<String, VecDeque<DateTime<Utc>>>,
}

impl Throttle {
    /// Record an event for `pod` if the limits allow it.
    pub fn allow(
        &mut self,
        pod: &str,
        now: DateTime<Utc>,
        min_interval: chrono::Duration,
        per_hour: u32,
    ) -> bool {
        let hour_ago = now - chrono::Duration::hours(1);
        let q = self.seen.entry(pod.to_owned()).or_default();
        while q.front().is_some_and(|t| *t <= hour_ago) {
            q.pop_front();
        }
        let ok = q.len() < per_hour as usize && q.back().is_none_or(|t| now - *t >= min_interval);
        if ok {
            q.push_back(now);
        }
        if q.is_empty() {
            self.seen.remove(pod);
        }
        ok
    }

    pub fn forget(&mut self, pod: &str) {
        self.seen.remove(pod);
    }
}

impl State {
    /// A pod is live while watched or connected.
    pub fn is_live(&self, pod: &str) -> bool {
        self.connected.get(pod).copied().unwrap_or(0) > 0 || self.watched_pods.contains(pod)
    }

    /// Forget a pod that is no longer live, releasing its lease.
    pub fn drop_pod_if_gone(&mut self, pod: &str) {
        if !self.is_live(pod) {
            self.leases.remove_pod(pod);
            self.annotated.remove(pod);
            self.reports.forget(pod);
            self.moves.forget(pod);
        }
    }

    /// Merge an account parsed from its Secret into the pool, keeping what
    /// only the controller knows: token health for an unchanged credential, a
    /// later in-memory cooldown, and a newer in-memory credential whose patch
    /// has not landed yet (a refresh spends the old refresh token, so the
    /// Secret's older copy must never replace it). Credential and health are
    /// carried only within the same Secret or the same owner: a Secret of
    /// another owner that duplicates the uuid never inherits the live token.
    pub fn merge_account(&mut self, mut incoming: Account) -> bool {
        if let Some(existing) = self.leases.account(&incoming.account_uuid) {
            let same_holder =
                existing.secret_name == incoming.secret_name || existing.owner == incoming.owner;
            if !same_holder {
                // Nothing carried over; upsert sees the owner conflict.
            } else if existing.credentials_json == incoming.credentials_json {
                incoming.token_healthy = existing.token_healthy;
                incoming.last_error = existing.last_error.clone().or(incoming.last_error);
            } else if newer(existing.token_expires_at, incoming.token_expires_at) {
                incoming.credentials_json = existing.credentials_json.clone();
                incoming.token_expires_at = existing.token_expires_at;
                incoming.token_healthy = existing.token_healthy;
            }
            incoming.cooldown_until = match (existing.cooldown_until, incoming.cooldown_until) {
                (Some(a), Some(b)) => Some(a.max(b)),
                (a, b) => a.or(b),
            };
        }
        self.leases.upsert_account(incoming)
    }

    /// The event a pod's agent should act on now. Its credential carries no
    /// refresh token.
    pub fn event_for(&self, pod: &str) -> LeaseEvent {
        match self.leases.lease_of(pod) {
            Some(a) => LeaseEvent::Assigned {
                slot_name: a.slot_name.clone(),
                account_uuid: a.account_uuid.clone(),
                is_fallback: a.is_fallback,
                // The controller is the only refresher: a pod gets the access
                // token, never the refresh token.
                credentials_json: cluster_swap_proto::without_refresh_token(&a.credentials_json),
                oauth_account_json: a.oauth_account_json.clone(),
            },
            None => LeaseEvent::Unassigned {
                reason: self.leases.unassigned_reason(pod),
                revoke: self.leases.withdrawn(pod),
            },
        }
    }
}

/// `a` is strictly later than `b` (an unknown expiry is the oldest).
pub fn newer(a: Option<DateTime<Utc>>, b: Option<DateTime<Utc>>) -> bool {
    match (a, b) {
        (Some(a), Some(b)) => a > b,
        (Some(_), None) => true,
        _ => false,
    }
}

/// Kubernetes writes decided under the lock, run after it is released.
#[derive(Debug, Default)]
pub struct Effects {
    pub wake: BTreeSet<String>,
    pub pod_annotations: BTreeMap<String, (Option<String>, String)>,
    pub secret_patches: Vec<(String, Value)>,
}

pub struct Shared {
    pub cfg: Config,
    /// Who is calling: the operator, or a worker pod by its token.
    pub auth: Verifier,
    pub namespace: String,
    state: Mutex<State>,
    pub wake: broadcast::Sender<Wake>,
    /// `None` in tests: Kubernetes writes are skipped.
    pub kube: Option<kube::Client>,
}

impl Shared {
    pub fn new(
        cfg: Config,
        auth: Verifier,
        namespace: String,
        kube: Option<kube::Client>,
    ) -> Arc<Self> {
        let (wake, _) = broadcast::channel(256);
        let mut state = State::default();
        state.leases.set_require_owner(cfg.require_owner);
        state
            .leases
            .set_near_limits(cfg.near_limit_five_hour_pct, cfg.near_limit_seven_day_pct);
        Arc::new(Shared {
            cfg,
            auth,
            namespace,
            state: Mutex::new(state),
            wake,
            kube,
        })
    }

    pub fn lock(&self) -> MutexGuard<'_, State> {
        self.state.lock().unwrap_or_else(|e| e.into_inner())
    }

    /// Reconcile, then collect the effects of `changes` plus the reconcile's
    /// own: wake the pods, and patch any pod annotation that differs from
    /// what was last written.
    pub fn settle(&self, st: &mut State, mut changes: Vec<Change>, now: DateTime<Utc>) -> Effects {
        changes.extend(st.leases.reconcile(now));
        let mut fx = Effects::default();
        for c in changes {
            fx.wake.insert(c.pod);
        }
        let pods: Vec<String> = st.watched_pods.iter().cloned().collect();
        for pod in pods {
            let lease = st.leases.lease_of(&pod);
            let desired = (
                lease.map(|a| a.slot_name.clone()),
                lease.is_some().to_string(),
            );
            if st.annotated.get(&pod) != Some(&desired) {
                st.annotated.insert(pod.clone(), desired.clone());
                fx.pod_annotations.insert(pod, desired);
            }
        }
        fx
    }

    /// Wake SSE streams and run the Kubernetes writes. Failed pod patches are
    /// forgotten from `annotated` so the next tick retries them.
    pub async fn publish(self: &Arc<Self>, fx: Effects) {
        for pod in fx.wake {
            let _ = self.wake.send(pod);
        }
        let Some(client) = self.kube.clone() else {
            return;
        };
        let pods: Api<Pod> = Api::namespaced(client.clone(), &self.namespace);
        for (pod, (slot, healthy)) in fx.pod_annotations {
            let patch = json!({"metadata": {"annotations": {
                keys::ACTIVE_ACCOUNT: slot,
                keys::ACCOUNT_HEALTHY: healthy,
            }}});
            if let Err(e) = pods
                .patch(&pod, &PatchParams::default(), &Patch::Merge(&patch))
                .await
            {
                tracing::warn!(pod, error = %e, "annotating pod failed; will retry");
                self.lock().annotated.remove(&pod);
            }
        }
        let secrets: Api<Secret> = Api::namespaced(client, &self.namespace);
        for (name, patch) in fx.secret_patches {
            if let Err(e) = secrets
                .patch(&name, &PatchParams::default(), &Patch::Merge(&patch))
                .await
            {
                tracing::warn!(secret = name, error = %e, "patching secret failed");
                if patch.get("data").is_some() {
                    self.lock().dirty_secrets.insert(name);
                }
            }
        }
    }

    /// Settle and publish in one step, for callers holding no lock.
    pub async fn reconcile_now(self: &Arc<Self>) {
        let fx = {
            let mut st = self.lock();
            self.settle(&mut st, Vec::new(), Utc::now())
        };
        self.publish(fx).await;
    }
}

/// Secret patch recording a cooldown.
pub fn cooldown_patch(until: DateTime<Utc>) -> Value {
    json!({"metadata": {"annotations": {
        keys::COOLDOWN_UNTIL: until.to_rfc3339_opts(chrono::SecondsFormat::Secs, true),
    }}})
}

/// Secret patch recording (or clearing, with `None`) a refresh error.
pub fn last_error_patch(error: Option<&str>) -> Value {
    json!({"metadata": {"annotations": { keys::LAST_ERROR: error }}})
}

/// Secret patch replacing the credential and clearing the last error.
pub fn credentials_patch(credentials_json: &str) -> Value {
    use base64::Engine;
    let b64 = base64::engine::general_purpose::STANDARD.encode(credentials_json);
    json!({
        "metadata": {"annotations": { keys::LAST_ERROR: Value::Null }},
        "data": { keys::CREDENTIALS_KEY: b64 },
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use chrono::{Duration, TimeZone};
    use clap::Parser;

    fn acct(creds: &str, exp: Option<DateTime<Utc>>) -> Account {
        Account {
            secret_name: "s".into(),
            slot_name: "a".into(),
            account_uuid: "u".into(),
            email: None,
            priority: 1,
            is_fallback: false,
            max_pods: 1,
            cooldown_until: None,
            token_healthy: true,
            last_error: None,
            credentials_json: creds.into(),
            oauth_account_json: "{}".into(),
            token_expires_at: exp,
            owner: None,
        }
    }

    #[test]
    fn merge_keeps_newer_in_memory_credential_and_later_cooldown() {
        let t = Utc.timestamp_opt(1_800_000_000, 0).unwrap();
        let mut st = State::default();
        let mut mem = acct("new", Some(t + Duration::hours(8)));
        mem.cooldown_until = Some(t + Duration::hours(2));
        st.leases.upsert_account(mem);

        let mut from_secret = acct("old", Some(t));
        from_secret.cooldown_until = Some(t + Duration::hours(1));
        st.merge_account(from_secret);
        let a = st.leases.account("u").unwrap();
        assert_eq!(a.credentials_json, "new");
        assert_eq!(a.cooldown_until, Some(t + Duration::hours(2)));

        // A genuinely newer Secret credential (a human re-login) wins.
        st.merge_account(acct("relogin", Some(t + Duration::hours(9))));
        assert_eq!(st.leases.account("u").unwrap().credentials_json, "relogin");
    }

    #[test]
    fn settle_annotates_only_on_change() {
        let shared = Shared::new(
            Config::for_tests(),
            Verifier::insecure(),
            "test".into(),
            None,
        );
        let mut st = shared.lock();
        st.leases.upsert_account(acct("{}", None));
        st.watched_pods.insert("p1".into());
        st.leases.register_pod("p1");
        let fx = shared.settle(&mut st, vec![], Utc::now());
        assert_eq!(
            fx.pod_annotations.get("p1"),
            Some(&(Some("a".to_string()), "true".to_string()))
        );
        assert!(fx.wake.contains("p1"));
        let fx = shared.settle(&mut st, vec![], Utc::now());
        assert!(fx.pod_annotations.is_empty());
        assert!(fx.wake.is_empty());
    }

    #[test]
    fn an_owner_without_a_healthy_account_marks_the_pod_unhealthy() {
        let shared = Shared::new(
            Config::for_tests(),
            Verifier::insecure(),
            "test".into(),
            None,
        );
        let mut st = shared.lock();
        // bob's account is healthy and free, alice's is unhealthy.
        st.leases.upsert_account(Account {
            owner: Some("alice".into()),
            ..acct("{}", None)
        });
        st.leases.mark_unhealthy("u", "invalid_grant");
        st.leases.upsert_account(Account {
            secret_name: "s-bob".into(),
            slot_name: "b".into(),
            account_uuid: "u-bob".into(),
            owner: Some("bob".into()),
            ..acct("{}", None)
        });
        st.watched_pods.insert("pa".into());
        st.leases.register_owned_pod("pa", Some("alice"));
        let fx = shared.settle(&mut st, vec![], Utc::now());
        assert_eq!(
            fx.pod_annotations.get("pa"),
            Some(&(None, "false".to_string())),
            "alice's pod waits rather than borrowing bob's account"
        );
        match st.event_for("pa") {
            LeaseEvent::Unassigned { reason, revoke } => {
                assert!(reason.contains("unhealthy"), "{reason}");
                assert!(!revoke, "an exhausted owner keeps its files");
            }
            other => panic!("{other:?}"),
        }
        // Her account recovers: the pod gets it and turns healthy.
        st.leases.set_credentials("u", "{}".into());
        let fx = shared.settle(&mut st, vec![], Utc::now());
        assert_eq!(
            fx.pod_annotations.get("pa"),
            Some(&(Some("a".to_string()), "true".to_string()))
        );
    }

    #[test]
    fn require_owner_comes_from_config() {
        let cfg = Config::parse_from([
            "test",
            "--insecure-no-auth",
            "--auth",
            "shared",
            "--require-owner",
        ]);
        let shared = Shared::new(cfg, Verifier::insecure(), "test".into(), None);
        let mut st = shared.lock();
        st.leases.upsert_account(acct("{}", None));
        st.watched_pods.insert("p1".into());
        st.leases.register_owned_pod("p1", None);
        let fx = shared.settle(&mut st, vec![], Utc::now());
        assert_eq!(
            fx.pod_annotations.get("p1"),
            Some(&(None, "false".to_string()))
        );
        match st.event_for("p1") {
            LeaseEvent::Unassigned { reason, .. } => {
                assert!(reason.contains("no owner"), "{reason}")
            }
            other => panic!("{other:?}"),
        }
    }

    #[test]
    fn a_withdrawn_lease_tells_the_agent_to_revoke() {
        let shared = Shared::new(
            Config::for_tests(),
            Verifier::insecure(),
            "test".into(),
            None,
        );
        let mut st = shared.lock();
        st.leases.upsert_account(Account {
            owner: Some("alice".into()),
            ..acct("{}", None)
        });
        st.watched_pods.insert("pa".into());
        st.leases.register_owned_pod("pa", Some("alice"));
        shared.settle(&mut st, vec![], Utc::now());
        assert!(matches!(st.event_for("pa"), LeaseEvent::Assigned { .. }));
        // The pod is relabelled to bob, who has no account: the lease is
        // taken back and the agent must drop alice's credential.
        st.leases.register_owned_pod("pa", Some("bob"));
        shared.settle(&mut st, vec![], Utc::now());
        match st.event_for("pa") {
            LeaseEvent::Unassigned { revoke, .. } => assert!(revoke),
            other => panic!("{other:?}"),
        }
        // Back to alice: assigned again, and nothing left to revoke.
        st.leases.register_owned_pod("pa", Some("alice"));
        shared.settle(&mut st, vec![], Utc::now());
        assert!(matches!(st.event_for("pa"), LeaseEvent::Assigned { .. }));
        assert!(!st.leases.withdrawn("pa"));
    }

    #[test]
    fn merge_never_carries_a_credential_across_owners() {
        let t = Utc.timestamp_opt(1_800_000_000, 0).unwrap();
        let mut st = State::default();
        st.leases
            .upsert_account(acct("live", Some(t + Duration::hours(8))));
        // A lower-named Secret of another owner with the same uuid and a
        // stale credential: it does not inherit the live token.
        let other = Account {
            secret_name: "a-first".into(),
            owner: Some("mallory".into()),
            ..acct("junk", Some(t))
        };
        st.merge_account(other);
        let a = st.leases.account("u").unwrap();
        assert_eq!(a.secret_name, "a-first");
        assert_eq!(a.credentials_json, "junk");
        // And the account is held back for its owner conflict.
        assert_eq!(st.leases.owner_conflict("u"), Some("s"));
    }

    #[test]
    fn throttle_spaces_and_caps_events() {
        let t = Utc.timestamp_opt(1_800_000_000, 0).unwrap();
        let mut th = Throttle::default();
        let gap = Duration::minutes(5);
        assert!(th.allow("p", t, gap, 3));
        assert!(!th.allow("p", t + Duration::minutes(4), gap, 3), "too soon");
        assert!(th.allow("q", t, gap, 3), "per pod");
        assert!(th.allow("p", t + Duration::minutes(5), gap, 3));
        assert!(th.allow("p", t + Duration::minutes(10), gap, 3));
        assert!(
            !th.allow("p", t + Duration::minutes(30), gap, 3),
            "hourly cap"
        );
        assert!(
            th.allow("p", t + Duration::minutes(61), gap, 3),
            "window slides"
        );
    }

    #[test]
    fn credentials_patch_is_base64() {
        let p = credentials_patch("{}");
        assert_eq!(p["data"][keys::CREDENTIALS_KEY], "e30=");
    }
}
