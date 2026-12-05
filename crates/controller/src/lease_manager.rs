//! The account pool and its leases: a pure state machine with no Kubernetes
//! or network in it, so every placement rule is unit-tested.
//!
//! Rules:
//!
//! - **Available**: not cooling down (`cooldown_until` absent or past), under
//!   `max_pods` leases, and the token healthy (no permanent refresh failure).
//! - **Strict fallback guard**: a fallback account is assigned only when no
//!   primary account is available. When a primary becomes available again,
//!   [`LeaseManager::reconcile`] moves pods off fallback accounts, pinned or
//!   not, so fallback quota is spent only while it must be.
//! - **Spread**: among the candidates, fewest leases first, then the lowest
//!   `priority` number, then slot name. Spreading keeps pods from bursting one
//!   account into its limit together.
//! - **Cooldown is cluster-wide**: a rate limit reported by one pod cools the
//!   account for all of them, and every pod on it moves at once rather than
//!   each discovering the limit on its own.
//! - **Pinned leases** (`cswap use`) survive rebalancing (except off a
//!   fallback when a primary is free) and move only when their account stops
//!   being usable. A pin respects `max_pods` like any other lease.
//!
//! Every mutation returns the pods whose assignment changed, which the caller
//! turns into annotation patches and SSE pushes.

use std::collections::{BTreeMap, BTreeSet};

use chrono::{DateTime, Utc};
use cluster_swap_proto::{AccountStatus, ClusterStatus, PodLease, PoolSummary};

/// One account as the controller holds it (credentials included).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Account {
    /// Name of the Secret it came from.
    pub secret_name: String,
    pub slot_name: String,
    pub account_uuid: String,
    pub email: Option<String>,
    pub priority: i32,
    pub is_fallback: bool,
    pub max_pods: u32,
    pub cooldown_until: Option<DateTime<Utc>>,
    pub token_healthy: bool,
    pub last_error: Option<String>,
    pub credentials_json: String,
    pub oauth_account_json: String,
    pub token_expires_at: Option<DateTime<Utc>>,
}

impl Account {
    fn cooling(&self, now: DateTime<Utc>) -> bool {
        self.cooldown_until.is_some_and(|t| t > now)
    }

    /// Usable by a pod already holding it: healthy and not cooling.
    fn usable(&self, now: DateTime<Utc>) -> bool {
        self.token_healthy && !self.cooling(now)
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
struct Lease {
    account_uuid: String,
    pinned: bool,
    assigned_at: DateTime<Utc>,
}

/// A pod whose assignment changed: `None` means it lost its account and none
/// was available.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Change {
    pub pod: String,
    pub account_uuid: Option<String>,
}

#[derive(Debug, thiserror::Error, PartialEq, Eq)]
pub enum LeaseError {
    #[error("no slot named {0:?}")]
    UnknownSlot(String),
    #[error("slot {0:?} is cooling down until {1}")]
    Cooling(String, DateTime<Utc>),
    #[error("slot {0:?} has an unhealthy token: {1}")]
    Unhealthy(String, String),
    #[error("slot {0:?} is full ({1} of {1} pods)")]
    Full(String, u32),
}

#[derive(Debug, Default)]
pub struct LeaseManager {
    /// By account uuid.
    accounts: BTreeMap<String, Account>,
    /// By pod name.
    leases: BTreeMap<String, Lease>,
    pods: BTreeSet<String>,
}

impl LeaseManager {
    pub fn new() -> Self {
        Self::default()
    }

    pub fn account(&self, uuid: &str) -> Option<&Account> {
        self.accounts.get(uuid)
    }

    pub fn accounts(&self) -> impl Iterator<Item = &Account> {
        self.accounts.values()
    }

    pub fn account_by_slot(&self, slot: &str) -> Option<&Account> {
        self.accounts.values().find(|a| a.slot_name == slot)
    }

    pub fn account_by_secret(&self, secret: &str) -> Option<&Account> {
        self.accounts.values().find(|a| a.secret_name == secret)
    }

    pub fn pods(&self) -> impl Iterator<Item = &String> {
        self.pods.iter()
    }

    /// The account a pod holds.
    pub fn lease_of(&self, pod: &str) -> Option<&Account> {
        self.accounts.get(&self.leases.get(pod)?.account_uuid)
    }

    pub fn pods_on(&self, uuid: &str) -> Vec<String> {
        self.leases
            .iter()
            .filter(|(_, l)| l.account_uuid == uuid)
            .map(|(p, _)| p.clone())
            .collect()
    }

    fn load(&self, uuid: &str) -> u32 {
        self.leases
            .values()
            .filter(|l| l.account_uuid == uuid)
            .count() as u32
    }

    fn available(&self, a: &Account, now: DateTime<Utc>) -> bool {
        a.usable(now) && self.load(&a.account_uuid) < a.max_pods
    }

    /// Whether any primary account can take another pod.
    pub fn primary_available(&self, now: DateTime<Utc>) -> bool {
        self.accounts
            .values()
            .any(|a| !a.is_fallback && self.available(a, now))
    }

    /// The account a new lease goes to, under the fallback guard and spread.
    fn pick(&self, now: DateTime<Utc>) -> Option<String> {
        let best = |fallback: bool| {
            self.accounts
                .values()
                .filter(|a| a.is_fallback == fallback && self.available(a, now))
                .min_by_key(|a| (self.load(&a.account_uuid), a.priority, a.slot_name.clone()))
                .map(|a| a.account_uuid.clone())
        };
        best(false).or_else(|| best(true))
    }

    /// Add or replace an account (from its Secret). Another Secret already
    /// carrying the same uuid wins by name order; the duplicate is ignored so
    /// one account is never counted twice. Returns `false` when ignored.
    pub fn upsert_account(&mut self, account: Account) -> bool {
        if let Some(existing) = self.accounts.get(&account.account_uuid)
            && existing.secret_name != account.secret_name
            && existing.secret_name < account.secret_name
        {
            return false;
        }
        // A Secret renamed its slot or changed uuid: drop the old entry.
        let stale: Vec<String> = self
            .accounts
            .values()
            .filter(|a| {
                a.secret_name == account.secret_name && a.account_uuid != account.account_uuid
            })
            .map(|a| a.account_uuid.clone())
            .collect();
        for uuid in stale {
            self.accounts.remove(&uuid);
        }
        self.accounts.insert(account.account_uuid.clone(), account);
        true
    }

    /// Remove the account a Secret held. Its pods lose their lease; the next
    /// [`Self::reconcile`] places them again.
    pub fn remove_secret(&mut self, secret_name: &str) {
        self.accounts.retain(|_, a| a.secret_name != secret_name);
    }

    /// Drop accounts whose Secret is not in `present` (a watcher resync).
    pub fn retain_secrets(&mut self, present: &BTreeSet<String>) {
        self.accounts
            .retain(|_, a| present.contains(&a.secret_name));
    }

    pub fn register_pod(&mut self, pod: &str) {
        self.pods.insert(pod.to_owned());
    }

    pub fn remove_pod(&mut self, pod: &str) {
        self.pods.remove(pod);
        self.leases.remove(pod);
    }

    /// Re-adopt a lease recorded on the pod (its `active-account` annotation)
    /// after a controller restart. Ignored if the pod already has a lease or
    /// the slot is unknown; capacity is not checked, so a restart never
    /// moves a running pod.
    pub fn restore_lease(&mut self, pod: &str, slot: &str, now: DateTime<Utc>) {
        if self.leases.contains_key(pod) {
            return;
        }
        if let Some(a) = self.account_by_slot(slot) {
            let uuid = a.account_uuid.clone();
            self.pods.insert(pod.to_owned());
            self.leases.insert(
                pod.to_owned(),
                Lease {
                    account_uuid: uuid,
                    pinned: false,
                    assigned_at: now,
                },
            );
        }
    }

    fn set_lease(
        &mut self,
        pod: &str,
        uuid: Option<String>,
        pinned: bool,
        now: DateTime<Utc>,
    ) -> Option<Change> {
        let old = self.leases.get(pod).map(|l| l.account_uuid.clone());
        match &uuid {
            Some(u) => {
                let same = old.as_deref() == Some(u.as_str());
                let assigned_at = if same {
                    self.leases[pod].assigned_at
                } else {
                    now
                };
                self.leases.insert(
                    pod.to_owned(),
                    Lease {
                        account_uuid: u.clone(),
                        pinned,
                        assigned_at,
                    },
                );
            }
            None => {
                self.leases.remove(pod);
            }
        }
        (old != uuid).then(|| Change {
            pod: pod.to_owned(),
            account_uuid: uuid,
        })
    }

    /// Bring every pod to a valid assignment: place pods without one, move
    /// pods off accounts that stopped being usable or disappeared, and move
    /// pods off fallback accounts while a primary is available. Run after
    /// every input change and on a timer (cooldowns expire with time).
    pub fn reconcile(&mut self, now: DateTime<Utc>) -> Vec<Change> {
        let mut changes = Vec::new();

        // 1. Release leases that are no longer valid.
        let pods: Vec<String> = self.pods.iter().cloned().collect();
        self.leases.retain(|p, _| self.pods.contains(p));
        let mut released = BTreeSet::new();
        for pod in &pods {
            if let Some(l) = self.leases.get(pod) {
                let ok = self
                    .accounts
                    .get(&l.account_uuid)
                    .is_some_and(|a| a.usable(now));
                if !ok {
                    self.leases.remove(pod);
                    released.insert(pod.clone());
                }
            }
        }

        // 2. Place every pod without a lease.
        for pod in &pods {
            if self.leases.contains_key(pod) {
                continue;
            }
            match self.pick(now) {
                Some(uuid) => changes.extend(self.set_lease(pod, Some(uuid), false, now)),
                // A pod that never had an account has nothing to retract.
                None if released.contains(pod) => changes.push(Change {
                    pod: pod.clone(),
                    account_uuid: None,
                }),
                None => {}
            }
        }

        // 3. Move pods off fallback accounts while primaries have room.
        for pod in &pods {
            let on_fallback = self.lease_of(pod).is_some_and(|a| a.is_fallback);
            if !on_fallback {
                continue;
            }
            let best_primary = self
                .accounts
                .values()
                .filter(|a| !a.is_fallback && self.available(a, now))
                .min_by_key(|a| (self.load(&a.account_uuid), a.priority, a.slot_name.clone()))
                .map(|a| a.account_uuid.clone());
            match best_primary {
                Some(uuid) => {
                    if let Some(c) = self.set_lease(pod, Some(uuid), false, now) {
                        changes.push(c);
                    }
                }
                None => break,
            }
        }

        dedupe_last(changes)
    }

    /// A pod hit a rate limit (`reason = rate_limit`) or asked to move
    /// (`manual`). A rate limit cools its account cluster-wide until
    /// `reset_at` and moves every pod on it; a manual rotate moves only this
    /// pod, to the best other account if there is one.
    ///
    /// `reported_uuid` is the account the pod saw limited; a value that is not
    /// the pod's current lease (it already moved) cools nothing, so a late
    /// report cannot knock out the account the pod was just given.
    pub fn rotate(
        &mut self,
        pod: &str,
        reported_uuid: Option<&str>,
        rate_limited: bool,
        reset_at: DateTime<Utc>,
        now: DateTime<Utc>,
    ) -> Vec<Change> {
        self.pods.insert(pod.to_owned());
        let current = self.leases.get(pod).map(|l| l.account_uuid.clone());
        let stale = matches!((reported_uuid, current.as_deref()), (Some(r), Some(c)) if r != c);
        if stale {
            return self.reconcile(now);
        }
        let mut changes = Vec::new();
        match (current, rate_limited) {
            (Some(uuid), true) => {
                self.cool(&uuid, reset_at);
            }
            (Some(uuid), false) => {
                // Move this pod only: pick with its account hidden; stay put
                // when there is nowhere else to go.
                let held = self.leases.remove(pod);
                let saved = self.accounts.remove(&uuid);
                let pick = self.pick(now);
                if let Some(a) = saved {
                    self.accounts.insert(uuid.clone(), a);
                }
                match pick {
                    Some(target) => {
                        changes.push(Change {
                            pod: pod.to_owned(),
                            account_uuid: Some(target.clone()),
                        });
                        self.leases.insert(
                            pod.to_owned(),
                            Lease {
                                account_uuid: target,
                                pinned: false,
                                assigned_at: now,
                            },
                        );
                    }
                    None => {
                        if let Some(l) = held {
                            self.leases.insert(pod.to_owned(), l);
                        }
                    }
                }
            }
            (None, _) => {}
        }
        changes.extend(self.reconcile(now));
        dedupe_last(changes)
    }

    /// Mark an account cooling down until `until` (keeps a later existing one).
    pub fn cool(&mut self, uuid: &str, until: DateTime<Utc>) {
        if let Some(a) = self.accounts.get_mut(uuid) {
            a.cooldown_until = Some(a.cooldown_until.map_or(until, |t| t.max(until)));
        }
    }

    /// Pin a pod to a slot (`cswap use`). Refused when the slot is unknown,
    /// cooling, unhealthy, or already holds `max_pods` other pods.
    pub fn use_slot(
        &mut self,
        pod: &str,
        slot: &str,
        now: DateTime<Utc>,
    ) -> Result<Vec<Change>, LeaseError> {
        let a = self
            .account_by_slot(slot)
            .ok_or_else(|| LeaseError::UnknownSlot(slot.to_owned()))?;
        if let Some(until) = a.cooldown_until.filter(|t| *t > now) {
            return Err(LeaseError::Cooling(slot.to_owned(), until));
        }
        if !a.token_healthy {
            return Err(LeaseError::Unhealthy(
                slot.to_owned(),
                a.last_error.clone().unwrap_or_default(),
            ));
        }
        let uuid = a.account_uuid.clone();
        let mine = self.leases.get(pod).is_some_and(|l| l.account_uuid == uuid);
        if !mine && self.load(&uuid) >= a.max_pods {
            return Err(LeaseError::Full(slot.to_owned(), a.max_pods));
        }
        self.pods.insert(pod.to_owned());
        Ok(self
            .set_lease(pod, Some(uuid), true, now)
            .into_iter()
            .collect())
    }

    /// Replace an account's credential (after a refresh or an adopted sync).
    pub fn set_credentials(&mut self, uuid: &str, credentials_json: String) {
        if let Some(a) = self.accounts.get_mut(uuid) {
            a.token_expires_at = cluster_swap_proto::token_expires_at(&credentials_json);
            a.credentials_json = credentials_json;
            a.token_healthy = true;
            a.last_error = None;
        }
    }

    /// Record a permanent refresh failure: the account takes no leases.
    pub fn mark_unhealthy(&mut self, uuid: &str, error: &str) {
        if let Some(a) = self.accounts.get_mut(uuid) {
            a.token_healthy = false;
            a.last_error = Some(error.to_owned());
        }
    }

    pub fn lease_view(&self, pod: &str) -> Option<PodLease> {
        let l = self.leases.get(pod)?;
        let a = self.accounts.get(&l.account_uuid)?;
        Some(PodLease {
            pod: pod.to_owned(),
            slot_name: a.slot_name.clone(),
            account_uuid: a.account_uuid.clone(),
            is_fallback: a.is_fallback,
            pinned: l.pinned,
            assigned_at: l.assigned_at,
        })
    }

    pub fn status(&self, now: DateTime<Utc>) -> ClusterStatus {
        let accounts = self
            .accounts
            .values()
            .map(|a| AccountStatus {
                slot_name: a.slot_name.clone(),
                account_uuid: a.account_uuid.clone(),
                email: a.email.clone(),
                priority: a.priority,
                is_fallback: a.is_fallback,
                max_pods: a.max_pods,
                active_pods: self.load(&a.account_uuid),
                cooldown_until: a.cooldown_until.filter(|t| *t > now),
                token_healthy: a.token_healthy,
                token_expires_at: a.token_expires_at,
                available: self.available(a, now),
                last_error: a.last_error.clone(),
            })
            .collect();
        let leases: Vec<PodLease> = self
            .pods
            .iter()
            .filter_map(|p| self.lease_view(p))
            .collect();
        let unassigned_pods = self
            .pods
            .iter()
            .filter(|p| !self.leases.contains_key(*p))
            .cloned()
            .collect();
        ClusterStatus {
            generated_at: now,
            fallback_active: leases.iter().any(|l| l.is_fallback),
            pool: Some(self.pool(now)),
            accounts,
            leases,
            unassigned_pods,
        }
    }

    /// Pool-wide counts, naming no account and no pod.
    pub fn pool(&self, now: DateTime<Utc>) -> PoolSummary {
        let leased = self
            .pods
            .iter()
            .filter(|p| self.lease_of(p).is_some())
            .count() as u32;
        PoolSummary {
            accounts: self.accounts.len() as u32,
            available: self
                .accounts
                .values()
                .filter(|a| self.available(a, now))
                .count() as u32,
            cooling: self.accounts.values().filter(|a| a.cooling(now)).count() as u32,
            unhealthy: self.accounts.values().filter(|a| !a.token_healthy).count() as u32,
            pods_leased: leased,
            pods_waiting: self.pods.len() as u32 - leased,
        }
    }

    /// What a worker pod may see: its own lease and account, and the pool's
    /// counts. Other accounts' names, uuids and emails, and other pods,
    /// stay with the operator's view ([`Self::status`]).
    pub fn status_for_pod(&self, pod: &str, now: DateTime<Utc>) -> ClusterStatus {
        let full = self.status(now);
        let lease = self.lease_view(pod);
        let mine = lease.as_ref().map(|l| l.account_uuid.clone());
        ClusterStatus {
            generated_at: now,
            accounts: full
                .accounts
                .into_iter()
                .filter(|a| Some(&a.account_uuid) == mine.as_ref())
                .collect(),
            unassigned_pods: if lease.is_none() && self.pods.contains(pod) {
                vec![pod.to_owned()]
            } else {
                Vec::new()
            },
            leases: lease.into_iter().collect(),
            fallback_active: full.fallback_active,
            pool: full.pool,
        }
    }
}

/// Keep each pod's last change only, in first-seen order. The caller reads the
/// pod's current lease when it acts on a change, so a stale entry is harmless.
fn dedupe_last(changes: Vec<Change>) -> Vec<Change> {
    let mut out: Vec<Change> = Vec::new();
    for c in changes {
        if let Some(existing) = out.iter_mut().find(|e| e.pod == c.pod) {
            *existing = c;
        } else {
            out.push(c);
        }
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;
    use chrono::{Duration, TimeZone};

    fn t0() -> DateTime<Utc> {
        Utc.timestamp_opt(1_800_000_000, 0).unwrap()
    }

    fn acct(n: &str, priority: i32, fallback: bool, max_pods: u32) -> Account {
        Account {
            secret_name: format!("secret-{n}"),
            slot_name: n.into(),
            account_uuid: format!("uuid-{n}"),
            email: None,
            priority,
            is_fallback: fallback,
            max_pods,
            cooldown_until: None,
            token_healthy: true,
            last_error: None,
            credentials_json: "{}".into(),
            oauth_account_json: "{}".into(),
            token_expires_at: None,
        }
    }

    fn slot_of(m: &LeaseManager, pod: &str) -> Option<String> {
        m.lease_of(pod).map(|a| a.slot_name.clone())
    }

    fn mgr(accounts: Vec<Account>, pods: &[&str]) -> LeaseManager {
        let mut m = LeaseManager::new();
        for a in accounts {
            m.upsert_account(a);
        }
        for p in pods {
            m.register_pod(p);
        }
        m
    }

    #[test]
    fn spreads_pods_least_loaded_then_priority() {
        let mut m = mgr(
            vec![acct("a", 20, false, 4), acct("b", 10, false, 4)],
            &["p1", "p2", "p3", "p4"],
        );
        let changes = m.reconcile(t0());
        assert_eq!(changes.len(), 4);
        // b first (priority 10), then a (less loaded), alternating.
        assert_eq!(slot_of(&m, "p1").as_deref(), Some("b"));
        assert_eq!(slot_of(&m, "p2").as_deref(), Some("a"));
        assert_eq!(m.pods_on("uuid-a").len(), 2);
        assert_eq!(m.pods_on("uuid-b").len(), 2);
        // Stable: a second reconcile changes nothing.
        assert!(m.reconcile(t0()).is_empty());
    }

    #[test]
    fn max_pods_is_enforced() {
        let mut m = mgr(vec![acct("a", 10, false, 1)], &["p1", "p2"]);
        m.reconcile(t0());
        assert_eq!(slot_of(&m, "p1").as_deref(), Some("a"));
        assert_eq!(slot_of(&m, "p2"), None);
        assert_eq!(m.status(t0()).unassigned_pods, vec!["p2".to_string()]);
    }

    #[test]
    fn fallback_only_when_primaries_exhausted() {
        let mut m = mgr(
            vec![acct("a", 10, false, 1), acct("fb", 1, true, 4)],
            &["p1", "p2"],
        );
        m.reconcile(t0());
        // fb has the better priority number, but primaries come first.
        assert_eq!(slot_of(&m, "p1").as_deref(), Some("a"));
        assert_eq!(slot_of(&m, "p2").as_deref(), Some("fb"));
        assert!(m.status(t0()).fallback_active);
    }

    #[test]
    fn rate_limit_cools_cluster_wide_and_moves_every_pod() {
        let mut m = mgr(
            vec![
                acct("a", 10, false, 4),
                acct("b", 20, false, 4),
                acct("fb", 1, true, 4),
            ],
            &["p1", "p2", "p3"],
        );
        m.reconcile(t0());
        let on_a = m.pods_on("uuid-a");
        assert!(!on_a.is_empty());
        let reporter = on_a[0].clone();
        let changes = m.rotate(
            &reporter,
            Some("uuid-a"),
            true,
            t0() + Duration::hours(1),
            t0(),
        );
        assert!(m.pods_on("uuid-a").is_empty());
        assert_eq!(
            m.pods_on("uuid-b").len(),
            3,
            "all go to the other primary, not fallback"
        );
        assert_eq!(changes.len(), on_a.len());
        assert!(
            !m.status(t0())
                .accounts
                .iter()
                .find(|a| a.slot_name == "a")
                .unwrap()
                .available
        );
    }

    #[test]
    fn primary_exhaustion_activates_fallback_and_recovery_releases_it() {
        let mut m = mgr(
            vec![acct("a", 10, false, 2), acct("fb", 1, true, 2)],
            &["p1", "p2"],
        );
        m.reconcile(t0());
        assert_eq!(m.pods_on("uuid-a").len(), 2);
        let reset = t0() + Duration::minutes(30);
        m.rotate("p1", None, true, reset, t0());
        assert_eq!(m.pods_on("uuid-fb").len(), 2);

        // Before the reset nothing moves back.
        assert!(m.reconcile(t0() + Duration::minutes(10)).is_empty());
        // After it, both pods return to the primary.
        let changes = m.reconcile(reset + Duration::seconds(1));
        assert_eq!(changes.len(), 2);
        assert_eq!(m.pods_on("uuid-a").len(), 2);
        assert!(m.pods_on("uuid-fb").is_empty());
    }

    #[test]
    fn recovery_respects_primary_capacity() {
        let mut m = mgr(
            vec![acct("a", 10, false, 1), acct("fb", 1, true, 4)],
            &["p1", "p2"],
        );
        m.cool("uuid-a", t0() + Duration::minutes(5));
        m.reconcile(t0());
        assert_eq!(m.pods_on("uuid-fb").len(), 2);
        m.reconcile(t0() + Duration::minutes(6));
        assert_eq!(m.pods_on("uuid-a").len(), 1);
        assert_eq!(m.pods_on("uuid-fb").len(), 1);
    }

    #[test]
    fn nothing_available_reports_unassigned() {
        let mut m = mgr(vec![acct("a", 10, false, 1)], &["p1"]);
        m.reconcile(t0());
        let changes = m.rotate("p1", None, true, t0() + Duration::hours(1), t0());
        assert_eq!(
            changes,
            vec![Change {
                pod: "p1".into(),
                account_uuid: None
            }]
        );
        assert_eq!(slot_of(&m, "p1"), None);
    }

    #[test]
    fn stale_rate_limit_report_cools_nothing() {
        let mut m = mgr(
            vec![acct("a", 10, false, 4), acct("b", 20, false, 4)],
            &["p1"],
        );
        m.reconcile(t0());
        assert_eq!(slot_of(&m, "p1").as_deref(), Some("a"));
        m.rotate("p1", Some("uuid-a"), true, t0() + Duration::hours(1), t0());
        assert_eq!(slot_of(&m, "p1").as_deref(), Some("b"));
        // A duplicate, late report naming the old account.
        m.rotate("p1", Some("uuid-a"), true, t0() + Duration::hours(1), t0());
        assert_eq!(slot_of(&m, "p1").as_deref(), Some("b"));
        assert!(m.account("uuid-b").unwrap().cooldown_until.is_none());
    }

    #[test]
    fn manual_rotate_moves_only_this_pod_without_cooling() {
        let mut m = mgr(
            vec![acct("a", 10, false, 4), acct("b", 20, false, 4)],
            &["p1", "p2"],
        );
        m.reconcile(t0());
        let p = m.pods_on("uuid-a")[0].clone();
        let changes = m.rotate(&p, None, false, t0(), t0());
        assert_eq!(changes.len(), 1);
        assert_eq!(slot_of(&m, &p).as_deref(), Some("b"));
        assert!(m.account("uuid-a").unwrap().cooldown_until.is_none());
    }

    #[test]
    fn use_slot_pins_and_validates() {
        let mut m = mgr(
            vec![acct("a", 10, false, 1), acct("b", 20, false, 1)],
            &["p1", "p2"],
        );
        m.reconcile(t0());
        assert_eq!(
            m.use_slot("p2", "nope", t0()),
            Err(LeaseError::UnknownSlot("nope".into()))
        );
        // A manual choice respects max_pods: a is p1's.
        assert_eq!(
            m.use_slot("p2", "a", t0()),
            Err(LeaseError::Full("a".into(), 1))
        );
        assert_eq!(m.pods_on("uuid-a"), vec!["p1".to_string()]);
        // Pinning the slot a pod already holds is fine.
        m.use_slot("p1", "a", t0()).unwrap();
        assert!(m.lease_view("p1").unwrap().pinned);
        m.remove_pod("p1");
        m.use_slot("p2", "a", t0()).unwrap();
        assert!(m.lease_view("p2").unwrap().pinned);
        // Pinned leases survive reconcile.
        m.register_pod("p1");
        m.reconcile(t0());
        assert_eq!(slot_of(&m, "p2").as_deref(), Some("a"));
        assert_eq!(slot_of(&m, "p1").as_deref(), Some("b"));
        m.remove_pod("p1");

        m.cool("uuid-b", t0() + Duration::hours(1));
        assert!(matches!(
            m.use_slot("p1", "b", t0()),
            Err(LeaseError::Cooling(..))
        ));
        m.mark_unhealthy("uuid-b", "invalid_grant");
        m.cool("uuid-b", t0());
        assert!(matches!(
            m.use_slot("p1", "b", t0() + Duration::hours(2)),
            Err(LeaseError::Unhealthy(..))
        ));
    }

    #[test]
    fn pod_view_shows_only_its_own_account() {
        let mut a = acct("a", 10, false, 1);
        a.email = Some("a@example.com".into());
        let mut b = acct("b", 20, false, 1);
        b.email = Some("b@example.com".into());
        let mut m = mgr(
            vec![a, b, acct("c", 30, false, 1)],
            &["p1", "p2", "p3", "p4"],
        );
        m.cool("uuid-c", t0() + Duration::hours(1));
        m.reconcile(t0());
        let v = m.status_for_pod("p1", t0());
        assert_eq!(v.accounts.len(), 1);
        assert_eq!(v.accounts[0].slot_name, "a");
        assert_eq!(v.leases.len(), 1);
        assert!(v.unassigned_pods.is_empty());
        let text = serde_json::to_string(&v).unwrap();
        for other in ["uuid-b", "b@example.com", "uuid-c", "p2", "p3"] {
            assert!(!text.contains(other), "{other} leaked: {text}");
        }
        assert_eq!(
            v.pool,
            Some(PoolSummary {
                accounts: 3,
                available: 0,
                cooling: 1,
                unhealthy: 0,
                pods_leased: 2,
                pods_waiting: 2,
            })
        );
        let waiting = m.status_for_pod("p4", t0());
        assert!(waiting.accounts.is_empty() && waiting.leases.is_empty());
        assert_eq!(waiting.unassigned_pods, vec!["p4".to_string()]);
    }

    #[test]
    fn unhealthy_token_moves_pods() {
        let mut m = mgr(
            vec![acct("a", 10, false, 4), acct("b", 20, false, 4)],
            &["p1"],
        );
        m.reconcile(t0());
        m.mark_unhealthy("uuid-a", "invalid_grant");
        let changes = m.reconcile(t0());
        assert_eq!(changes[0].account_uuid.as_deref(), Some("uuid-b"));
        m.set_credentials("uuid-a", r#"{"claudeAiOauth":{"accessToken":"x"}}"#.into());
        assert!(m.account("uuid-a").unwrap().token_healthy);
    }

    #[test]
    fn restart_restores_leases_without_moving_pods() {
        let mut m = mgr(vec![acct("a", 10, false, 1), acct("b", 20, false, 1)], &[]);
        // Annotation says p1 is on b, even though a would be picked fresh.
        m.restore_lease("p1", "b", t0());
        m.restore_lease("p2", "missing", t0());
        m.register_pod("p2");
        let changes = m.reconcile(t0());
        assert_eq!(slot_of(&m, "p1").as_deref(), Some("b"));
        assert_eq!(
            changes,
            vec![Change {
                pod: "p2".into(),
                account_uuid: Some("uuid-a".into())
            }]
        );
    }

    #[test]
    fn removed_secret_and_pod() {
        let mut m = mgr(
            vec![acct("a", 10, false, 4), acct("b", 20, false, 4)],
            &["p1"],
        );
        m.reconcile(t0());
        m.remove_secret("secret-a");
        let changes = m.reconcile(t0());
        assert_eq!(changes[0].account_uuid.as_deref(), Some("uuid-b"));
        m.remove_pod("p1");
        assert!(m.pods_on("uuid-b").is_empty());
        let mut present = BTreeSet::new();
        present.insert("secret-x".to_string());
        m.retain_secrets(&present);
        assert_eq!(m.accounts().count(), 0);
    }

    #[test]
    fn duplicate_uuid_across_secrets_counted_once() {
        let mut m = LeaseManager::new();
        assert!(m.upsert_account(acct("a", 10, false, 4)));
        let mut dup = acct("a", 10, false, 4);
        dup.secret_name = "secret-z".into();
        dup.slot_name = "z".into();
        assert!(!m.upsert_account(dup));
        assert_eq!(m.accounts().count(), 1);
        assert_eq!(m.account("uuid-a").unwrap().slot_name, "a");
    }
}
