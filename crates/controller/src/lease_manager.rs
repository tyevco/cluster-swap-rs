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
//! - **Owners**: an account may belong to an owner (its Secret's
//!   `cluster-swap.dev/owner-slug` label) and a pod may belong to one (its
//!   `herdr.dev/owner-slug` label). An owned pod is leased only its owner's
//!   accounts, fallbacks included, and an owned account goes to no other
//!   pod. Unowned pods share the unowned accounts, unless `require_owner` is
//!   set, which leases nothing to them. Every rule above (fallback guard,
//!   spread, rotation) runs inside the pod's owner's accounts: an owner whose
//!   accounts are all exhausted waits rather than borrowing another's.
//!
//! - **Near the limit** (proactive): an account whose last usage reading is
//!   at or over a threshold (5-hour or weekly, [`LeaseManager::set_near_limits`])
//!   is picked last, and [`LeaseManager::reconcile`] moves unpinned pods off it
//!   to an account of the same kind (primary or fallback) that is not, so
//!   they rarely reach a limit at all. It stays usable: a near account beats
//!   no account. Readings come from the usage poller ([`crate::usage`]).
//!   Among equally loaded accounts, the less used one goes first.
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
    /// Owner slug: leased only to pods of the same owner. `None` is the
    /// shared pool of unowned pods.
    pub owner: Option<String>,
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
    /// Known pods and their owner slug.
    pods: BTreeMap<String, Option<String>>,
    /// Lease nothing to pods without an owner.
    require_owner: bool,
    /// Pods whose lease was taken back because they may no longer hold the
    /// account (an owner label changed, `require_owner`, or an owner
    /// conflict): their agent must remove the credential, not keep it.
    withdrawn: BTreeSet<String>,
    /// Secrets ignored because another Secret carries the same account uuid,
    /// by Secret name. Kept so the account comes back when the winner goes,
    /// and so a duplicate with a different owner is seen as a conflict.
    shadowed: BTreeMap<String, Account>,
    /// Last usage reading per account uuid.
    usage: BTreeMap<String, Usage>,
    /// Near-limit thresholds, percent (5-hour, weekly); 0 turns one off.
    near_limits: (u8, u8),
}

/// An account's usage, percent of each window, as last read.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct Usage {
    pub five_hour: Option<u8>,
    pub seven_day: Option<u8>,
}

impl LeaseManager {
    pub fn new() -> Self {
        Self::default()
    }

    /// Near-limit thresholds in percent, 5-hour and weekly (0 turns one off).
    pub fn set_near_limits(&mut self, five_hour: u8, seven_day: u8) {
        self.near_limits = (five_hour, seven_day);
    }

    /// Record an account's usage reading. Returns whether it is now near its
    /// limit.
    pub fn set_usage(&mut self, uuid: &str, usage: Usage) -> bool {
        self.usage.insert(uuid.to_owned(), usage);
        self.near(uuid)
    }

    pub fn usage_of(&self, uuid: &str) -> Option<Usage> {
        self.usage.get(uuid).copied()
    }

    /// How used an account is, for ordering equally loaded ones: the higher
    /// of its two windows, percent (0 when never read).
    fn used(&self, uuid: &str) -> u8 {
        self.usage
            .get(uuid)
            .map(|u| u.five_hour.unwrap_or(0).max(u.seven_day.unwrap_or(0)))
            .unwrap_or(0)
    }

    /// At or over a near-limit threshold by its last reading.
    pub fn near(&self, uuid: &str) -> bool {
        let Some(u) = self.usage.get(uuid) else {
            return false;
        };
        let over = |pct: Option<u8>, limit: u8| limit > 0 && pct.is_some_and(|p| p >= limit);
        over(u.five_hour, self.near_limits.0) || over(u.seven_day, self.near_limits.1)
    }

    /// Refuse every lease to pods without an owner (`CSWAP_REQUIRE_OWNER`).
    pub fn set_require_owner(&mut self, require: bool) {
        self.require_owner = require;
    }

    /// The owner slug of a known pod.
    pub fn pod_owner(&self, pod: &str) -> Option<&str> {
        self.pods.get(pod)?.as_deref()
    }

    /// Whether `a`'s owner is `pod`'s: same owner, or both unowned and
    /// unowned pods allowed. Never across owners.
    fn owner_match(&self, pod: &str, a: &Account) -> bool {
        match self.pod_owner(pod) {
            Some(owner) => a.owner.as_deref() == Some(owner),
            None => !self.require_owner && a.owner.is_none(),
        }
    }

    /// Whether `pod` may hold `a` at all: its owner's, and not claimed by a
    /// Secret of another owner as well.
    fn eligible(&self, pod: &str, a: &Account) -> bool {
        self.owner_match(pod, a) && self.owner_conflict(&a.account_uuid).is_none()
    }

    /// Another Secret carries this account's uuid with a different owner:
    /// the account's owner is ambiguous, so nobody may hold it until one of
    /// the Secrets is removed or relabelled. Returns that Secret's name.
    pub fn owner_conflict(&self, uuid: &str) -> Option<&str> {
        let active = self.accounts.get(uuid)?;
        self.shadowed
            .values()
            .find(|s| s.account_uuid == uuid && s.owner != active.owner)
            .map(|s| s.secret_name.as_str())
    }

    /// Whether `pod`'s lease was taken back because it may no longer hold
    /// that account, so its agent must remove the credential it has.
    pub fn withdrawn(&self, pod: &str) -> bool {
        self.withdrawn.contains(pod) && !self.leases.contains_key(pod)
    }

    /// The account named `slot` that `pod` may hold. Slot names need not be
    /// unique across owners, so the lookup is within the pod's own.
    fn eligible_slot(&self, pod: &str, slot: &str) -> Option<&Account> {
        self.accounts
            .values()
            .find(|a| a.slot_name == slot && self.eligible(pod, a))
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
        self.pods.keys()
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

    /// The best available account of one kind (primary or fallback) that
    /// `pod` may hold, by spread.
    fn best(&self, pod: &str, fallback: bool, now: DateTime<Utc>) -> Option<String> {
        self.accounts
            .values()
            .filter(|a| {
                a.is_fallback == fallback && self.eligible(pod, a) && self.available(a, now)
            })
            .min_by_key(|a| {
                (
                    self.near(&a.account_uuid),
                    self.load(&a.account_uuid),
                    self.used(&a.account_uuid),
                    a.priority,
                    a.slot_name.clone(),
                )
            })
            .map(|a| a.account_uuid.clone())
    }

    /// The account a new lease for `pod` goes to, under the fallback guard
    /// and spread, among the accounts its owner may use.
    fn pick(&self, pod: &str, now: DateTime<Utc>) -> Option<String> {
        self.best(pod, false, now)
            .or_else(|| self.best(pod, true, now))
    }

    /// Why a pod without a lease has none, for its agent.
    pub fn unassigned_reason(&self, pod: &str) -> String {
        let owner = self.pod_owner(pod);
        if owner.is_none() && self.require_owner {
            return "this pod has no owner and the controller leases only to owned pods".into();
        }
        if !self.accounts.values().any(|a| self.owner_match(pod, a)) {
            return match owner {
                Some(o) => format!("no accounts configured for owner {o:?}"),
                None => "no accounts configured".into(),
            };
        }
        if !self.accounts.values().any(|a| self.eligible(pod, a)) {
            return "this pod's accounts are held back: another Secret carries the same \
                    accountUuid with a different owner"
                .into();
        }
        "every account is cooling down, full or unhealthy".into()
    }

    /// Add or replace an account (from its Secret). Another Secret already
    /// carrying the same uuid wins by name order; the duplicate is set aside
    /// so one account is never counted twice, and comes back if the winner
    /// goes. Duplicates with different owners make the account unleasable
    /// ([`Self::owner_conflict`]) whichever wins. Returns `false` when set
    /// aside.
    pub fn upsert_account(&mut self, account: Account) -> bool {
        self.shadowed.remove(&account.secret_name);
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
            self.remove_active(&uuid);
        }
        if let Some(existing) = self.accounts.get(&account.account_uuid)
            && existing.secret_name != account.secret_name
        {
            if existing.secret_name < account.secret_name {
                self.shadowed.insert(account.secret_name.clone(), account);
                return false;
            }
            let loser = existing.clone();
            self.shadowed.insert(loser.secret_name.clone(), loser);
        }
        self.accounts.insert(account.account_uuid.clone(), account);
        true
    }

    /// Drop the active account `uuid` and promote the first Secret set aside
    /// for the same uuid, if any. Its credential is carried over only from
    /// the same owner (a refresh may have spent the copy in its Secret).
    fn remove_active(&mut self, uuid: &str) {
        let Some(old) = self.accounts.remove(uuid) else {
            return;
        };
        let Some(name) = self
            .shadowed
            .values()
            .find(|s| s.account_uuid == uuid)
            .map(|s| s.secret_name.clone())
        else {
            return;
        };
        let mut next = self.shadowed.remove(&name).expect("just found");
        if next.owner == old.owner
            && next.credentials_json != old.credentials_json
            && old.token_expires_at > next.token_expires_at
        {
            next.credentials_json = old.credentials_json;
            next.token_expires_at = old.token_expires_at;
            next.token_healthy = old.token_healthy;
        }
        next.cooldown_until = next.cooldown_until.max(old.cooldown_until);
        self.accounts.insert(uuid.to_owned(), next);
    }

    /// Remove the account a Secret held. Its pods lose their lease; the next
    /// [`Self::reconcile`] places them again.
    pub fn remove_secret(&mut self, secret_name: &str) {
        self.shadowed.remove(secret_name);
        let gone: Vec<String> = self
            .accounts
            .values()
            .filter(|a| a.secret_name == secret_name)
            .map(|a| a.account_uuid.clone())
            .collect();
        for uuid in gone {
            self.remove_active(&uuid);
        }
    }

    /// Drop accounts whose Secret is not in `present` (a watcher resync).
    pub fn retain_secrets(&mut self, present: &BTreeSet<String>) {
        self.shadowed.retain(|name, _| present.contains(name));
        let gone: Vec<String> = self
            .accounts
            .values()
            .filter(|a| !present.contains(&a.secret_name))
            .map(|a| a.account_uuid.clone())
            .collect();
        for uuid in gone {
            self.remove_active(&uuid);
        }
    }

    /// Know a pod, keeping the owner already recorded for it (a pod first
    /// seen here is unowned).
    pub fn register_pod(&mut self, pod: &str) {
        self.pods.entry(pod.to_owned()).or_default();
    }

    /// Know a pod and record its owner (from the pod watcher, the only
    /// source of owners). A changed owner takes effect at the next
    /// [`Self::reconcile`], which drops a lease the new owner may not hold.
    pub fn register_owned_pod(&mut self, pod: &str, owner: Option<&str>) {
        self.pods.insert(pod.to_owned(), owner.map(str::to_owned));
    }

    pub fn remove_pod(&mut self, pod: &str) {
        self.pods.remove(pod);
        self.leases.remove(pod);
        self.withdrawn.remove(pod);
    }

    /// Re-adopt a lease recorded on the pod (its `active-account` annotation)
    /// after a controller restart. Ignored if the pod already has a lease or
    /// the slot is unknown; capacity is not checked, so a restart never
    /// moves a running pod. A slot the pod's owner may not hold is not
    /// restored (the next reconcile places the pod within its owner), and
    /// the pod is marked [`Self::withdrawn`]: it still has that credential.
    pub fn restore_lease(&mut self, pod: &str, slot: &str, now: DateTime<Utc>) {
        if self.leases.contains_key(pod) {
            return;
        }
        self.register_pod(pod);
        let Some(a) = self.eligible_slot(pod, slot) else {
            if self.account_by_slot(slot).is_some() {
                self.withdrawn.insert(pod.to_owned());
            }
            return;
        };
        {
            let uuid = a.account_uuid.clone();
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
                self.withdrawn.remove(pod);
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
    /// pods off fallback accounts while a primary of their owner is
    /// available. Run after every input change and on a timer (cooldowns
    /// expire with time).
    pub fn reconcile(&mut self, now: DateTime<Utc>) -> Vec<Change> {
        let mut changes = Vec::new();

        // 1. Release leases that are no longer valid: the account is gone,
        //    unusable, or not the pod's owner's (either label changed). A
        //    lease the pod may no longer hold is withdrawn: its agent removes
        //    the credential rather than keeping it.
        let pods: Vec<String> = self.pods.keys().cloned().collect();
        self.leases.retain(|p, _| self.pods.contains_key(p));
        self.withdrawn.retain(|p| self.pods.contains_key(p));
        let mut released = BTreeSet::new();
        for pod in &pods {
            if let Some(l) = self.leases.get(pod) {
                let (ok, withdraw) = match self.accounts.get(&l.account_uuid) {
                    Some(a) if !self.eligible(pod, a) => (false, true),
                    Some(a) => (a.usable(now), false),
                    None => (false, false),
                };
                if !ok {
                    self.leases.remove(pod);
                    released.insert(pod.clone());
                    if withdraw {
                        self.withdrawn.insert(pod.clone());
                    }
                }
            }
        }

        // 2. Place every pod without a lease.
        for pod in &pods {
            if self.leases.contains_key(pod) {
                continue;
            }
            match self.pick(pod, now) {
                Some(uuid) => changes.extend(self.set_lease(pod, Some(uuid), false, now)),
                // A pod that never had an account has nothing to retract.
                None if released.contains(pod) => changes.push(Change {
                    pod: pod.clone(),
                    account_uuid: None,
                }),
                None => {}
            }
        }

        // 3. Move pods off fallback accounts while a primary of their owner
        //    has room.
        for pod in &pods {
            let on_fallback = self.lease_of(pod).is_some_and(|a| a.is_fallback);
            if !on_fallback {
                continue;
            }
            if let Some(uuid) = self.best(pod, false, now)
                && let Some(c) = self.set_lease(pod, Some(uuid), false, now)
            {
                changes.push(c);
            }
        }

        // 4. Move unpinned pods off accounts near their limit, to one of the
        //    same kind that is not (never onto a fallback for this).
        for pod in &pods {
            let Some(lease) = self.leases.get(pod) else {
                continue;
            };
            if lease.pinned || !self.near(&lease.account_uuid) {
                continue;
            }
            let fallback = self.lease_of(pod).is_some_and(|a| a.is_fallback);
            if let Some(uuid) = self.best(pod, fallback, now)
                && !self.near(&uuid)
                && let Some(c) = self.set_lease(pod, Some(uuid), false, now)
            {
                changes.push(c);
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
        self.register_pod(pod);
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
                let pick = self.pick(pod, now);
                if let Some(a) = saved {
                    self.accounts.insert(uuid.clone(), a);
                }
                match pick {
                    Some(target) => {
                        self.withdrawn.remove(pod);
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
    /// another owner's, cooling, unhealthy, or already holds `max_pods`
    /// other pods.
    pub fn use_slot(
        &mut self,
        pod: &str,
        slot: &str,
        now: DateTime<Utc>,
    ) -> Result<Vec<Change>, LeaseError> {
        // Another owner's slot is reported exactly like a missing one, so a
        // pod learns nothing about other owners' slot names.
        let a = self
            .eligible_slot(pod, slot)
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
        self.register_pod(pod);
        Ok(self
            .set_lease(pod, Some(uuid), true, now)
            .into_iter()
            .collect())
    }

    /// Replace an account's credential (after a refresh).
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
                available: self.available(a, now) && self.owner_conflict(&a.account_uuid).is_none(),
                last_error: match self.owner_conflict(&a.account_uuid) {
                    Some(other) => Some(format!(
                        "held back: Secret {other:?} carries the same accountUuid with a \
                         different owner"
                    )),
                    None => a.last_error.clone(),
                },
                owner: a.owner.clone(),
                five_hour_pct: self.usage_of(&a.account_uuid).and_then(|u| u.five_hour),
                seven_day_pct: self.usage_of(&a.account_uuid).and_then(|u| u.seven_day),
                near_limit: self.near(&a.account_uuid),
            })
            .collect();
        let leases: Vec<PodLease> = self
            .pods
            .keys()
            .filter_map(|p| self.lease_view(p))
            .collect();
        let unassigned_pods = self
            .pods
            .keys()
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
        self.summarize(self.accounts.values(), self.pods.keys(), now)
    }

    /// The counts a pod may see: its owner's accounts and pods only (the
    /// unowned pool for an unowned pod), so no pod watches another owner's
    /// seats.
    pub fn pool_for_pod(&self, pod: &str, now: DateTime<Utc>) -> PoolSummary {
        let owner = self.pods.get(pod).cloned().flatten();
        self.summarize(
            self.accounts.values().filter(|a| self.owner_match(pod, a)),
            self.pods
                .iter()
                .filter(|(_, o)| **o == owner)
                .map(|(p, _)| p),
            now,
        )
    }

    fn summarize<'a>(
        &'a self,
        accounts: impl Iterator<Item = &'a Account>,
        pods: impl Iterator<Item = &'a String>,
        now: DateTime<Utc>,
    ) -> PoolSummary {
        let mut s = PoolSummary {
            accounts: 0,
            available: 0,
            cooling: 0,
            unhealthy: 0,
            pods_leased: 0,
            pods_waiting: 0,
        };
        for a in accounts {
            s.accounts += 1;
            if self.available(a, now) && self.owner_conflict(&a.account_uuid).is_none() {
                s.available += 1;
            }
            if a.cooling(now) {
                s.cooling += 1;
            }
            if !a.token_healthy {
                s.unhealthy += 1;
            }
        }
        for p in pods {
            if self.lease_of(p).is_some() {
                s.pods_leased += 1;
            } else {
                s.pods_waiting += 1;
            }
        }
        s
    }

    /// What a worker pod may see: its own lease and account, and the pool's
    /// counts. Other accounts' names, uuids and emails, and other pods,
    /// stay with the operator's view ([`Self::status`]), and so do owners.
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
                .map(|a| AccountStatus { owner: None, ..a })
                .collect(),
            unassigned_pods: if lease.is_none() && self.pods.contains_key(pod) {
                vec![pod.to_owned()]
            } else {
                Vec::new()
            },
            leases: lease.into_iter().collect(),
            fallback_active: full.fallback_active,
            pool: Some(self.pool_for_pod(pod, now)),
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
            owner: None,
        }
    }

    fn owned(n: &str, owner: &str, priority: i32, fallback: bool, max_pods: u32) -> Account {
        Account {
            owner: Some(owner.into()),
            ..acct(n, priority, fallback, max_pods)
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
    fn near_limit_accounts_are_picked_last_and_left() {
        let mut m = mgr(
            vec![
                acct("a", 10, false, 4),
                acct("b", 20, false, 4),
                acct("fb", 10, true, 4),
            ],
            &["p1"],
        );
        m.set_near_limits(90, 95);
        m.reconcile(t0());
        assert_eq!(slot_of(&m, "p1").as_deref(), Some("a"));
        // a's week runs out: p1 moves to b, before it hits the limit.
        let five = |p| Usage {
            five_hour: Some(p),
            seven_day: Some(10),
        };
        assert!(m.set_usage(
            "uuid-a",
            Usage {
                five_hour: Some(5),
                seven_day: Some(96)
            }
        ));
        let changes = m.reconcile(t0());
        assert_eq!(changes.len(), 1, "{changes:?}");
        assert_eq!(slot_of(&m, "p1").as_deref(), Some("b"));
        assert_eq!(m.status(t0()).accounts[0].seven_day_pct, Some(96));
        assert!(m.status(t0()).accounts[0].near_limit);
        // A new pod goes to b too, a being near.
        m.register_pod("p2");
        m.reconcile(t0());
        assert_eq!(slot_of(&m, "p2").as_deref(), Some("b"));
        // Both primaries near: nobody moves onto the fallback for it, and a
        // near account still beats none.
        m.set_usage("uuid-b", five(91));
        assert!(m.reconcile(t0()).is_empty());
        assert_eq!(slot_of(&m, "p1").as_deref(), Some("b"));
        m.register_pod("p3");
        m.reconcile(t0());
        assert!(
            slot_of(&m, "p3").is_some_and(|s| s != "fb"),
            "a near primary before the fallback"
        );
    }

    #[test]
    fn equally_loaded_accounts_go_less_used_first() {
        let mut m = mgr(
            vec![acct("a", 10, false, 4), acct("b", 20, false, 4)],
            &["p1"],
        );
        m.set_near_limits(90, 95);
        m.set_usage(
            "uuid-a",
            Usage {
                five_hour: Some(30),
                seven_day: Some(88),
            },
        );
        m.set_usage(
            "uuid-b",
            Usage {
                five_hour: Some(0),
                seven_day: Some(17),
            },
        );
        m.reconcile(t0());
        assert_eq!(
            slot_of(&m, "p1").as_deref(),
            Some("b"),
            "priority yields to usage"
        );
    }

    #[test]
    fn near_limit_leaves_pins_and_can_be_off() {
        let mut m = mgr(
            vec![acct("a", 10, false, 4), acct("b", 20, false, 4)],
            &["p1"],
        );
        m.set_near_limits(90, 95);
        m.use_slot("p1", "a", t0()).unwrap();
        m.set_usage(
            "uuid-a",
            Usage {
                five_hour: Some(99),
                seven_day: None,
            },
        );
        assert!(
            m.reconcile(t0()).is_empty(),
            "a pin stays until its account is unusable"
        );
        // Thresholds off: no reading makes an account near.
        let mut m = mgr(
            vec![acct("a", 10, false, 4), acct("b", 20, false, 4)],
            &["p1"],
        );
        m.set_near_limits(0, 0);
        m.reconcile(t0());
        assert!(!m.set_usage(
            "uuid-a",
            Usage {
                five_hour: Some(100),
                seven_day: Some(100)
            }
        ));
        assert!(m.reconcile(t0()).is_empty());
        assert_eq!(slot_of(&m, "p1").as_deref(), Some("a"));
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

    /// alice: a1, a2 (primaries), afb (fallback); bob: b1; shared: s1.
    fn owners_mgr() -> LeaseManager {
        let mut m = mgr(
            vec![
                owned("a1", "alice", 10, false, 1),
                owned("a2", "alice", 20, false, 1),
                owned("afb", "alice", 1, true, 1),
                owned("b1", "bob", 1, false, 4),
                acct("s1", 1, false, 4),
            ],
            &[],
        );
        m.register_owned_pod("pa1", Some("alice"));
        m.register_owned_pod("pb1", Some("bob"));
        m.register_owned_pod("pu1", None);
        m
    }

    fn owner_of_lease(m: &LeaseManager, pod: &str) -> Option<String> {
        m.lease_of(pod).and_then(|a| a.owner.clone())
    }

    #[test]
    fn owned_pod_gets_only_its_owners_accounts_fallback_included() {
        let mut m = owners_mgr();
        m.register_owned_pod("pa2", Some("alice"));
        m.register_owned_pod("pa3", Some("alice"));
        m.register_owned_pod("pa4", Some("alice"));
        m.reconcile(t0());
        // alice's two primaries, then her own fallback, though bob's and the
        // shared account have room and better priority numbers.
        let mut alice: Vec<String> = ["pa1", "pa2", "pa3"]
            .iter()
            .filter_map(|p| slot_of(&m, p))
            .collect();
        alice.sort();
        assert_eq!(alice, vec!["a1", "a2", "afb"]);
        assert_eq!(slot_of(&m, "pa4"), None, "alice is exhausted: she waits");
        assert_eq!(slot_of(&m, "pb1").as_deref(), Some("b1"));
        assert_eq!(slot_of(&m, "pu1").as_deref(), Some("s1"));
        assert!(m.pods_on("uuid-b1").iter().all(|p| p == "pb1"));
        assert!(m.pods_on("uuid-s1").iter().all(|p| p == "pu1"));
        assert_eq!(
            m.unassigned_reason("pa4"),
            "every account is cooling down, full or unhealthy"
        );
    }

    #[test]
    fn a_pools_seats_go_to_its_pods_only_and_its_pods_get_nothing_else() {
        // k8s_store::lease_owner: a lane 2 pool's pod is owner "pool.<pool>".
        let mut m = mgr(
            vec![
                owned("lab1", "pool.review", 1, false, 1),
                owned("lab2", "pool.review", 2, false, 1),
                owned("a1", "alice", 1, false, 4),
                acct("s1", 1, false, 4),
            ],
            &[],
        );
        m.register_owned_pod("review-0", Some("pool.review"));
        m.register_owned_pod("review-1", Some("pool.review"));
        m.register_owned_pod("review-2", Some("pool.review"));
        m.register_owned_pod("other-0", Some("pool.other"));
        m.register_owned_pod("pa1", Some("alice"));
        m.register_owned_pod("pu1", None);
        m.reconcile(t0());
        let mut pool: Vec<String> = ["review-0", "review-1"]
            .iter()
            .filter_map(|p| slot_of(&m, p))
            .collect();
        pool.sort();
        assert_eq!(pool, vec!["lab1", "lab2"]);
        assert_eq!(
            slot_of(&m, "review-2"),
            None,
            "the pool's seats are full: it waits"
        );
        assert_eq!(slot_of(&m, "other-0"), None, "another pool has no seats");
        assert_eq!(slot_of(&m, "pa1").as_deref(), Some("a1"));
        assert_eq!(
            slot_of(&m, "pu1").as_deref(),
            Some("s1"),
            "never a pool seat"
        );
        assert_eq!(
            m.use_slot("pu1", "lab1", t0()),
            Err(LeaseError::UnknownSlot("lab1".into()))
        );
        assert_eq!(
            m.use_slot("review-2", "s1", t0()),
            Err(LeaseError::UnknownSlot("s1".into()))
        );
    }

    #[test]
    fn another_owners_pod_never_gets_them() {
        let mut m = owners_mgr();
        m.register_owned_pod("pc1", Some("carol"));
        m.reconcile(t0());
        assert_eq!(slot_of(&m, "pc1"), None, "carol has no accounts");
        assert_eq!(
            m.unassigned_reason("pc1"),
            "no accounts configured for owner \"carol\""
        );
        // Not by a pin, nor by a restored annotation.
        assert_eq!(
            m.use_slot("pc1", "a2", t0()),
            Err(LeaseError::UnknownSlot("a2".into()))
        );
        assert_eq!(
            m.use_slot("pb1", "a2", t0()),
            Err(LeaseError::UnknownSlot("a2".into()))
        );
        m.restore_lease("pc1", "a2", t0());
        assert_eq!(slot_of(&m, "pc1"), None);
        // Nor by a rotation.
        m.rotate("pc1", None, false, t0(), t0());
        assert_eq!(slot_of(&m, "pc1"), None);
        // bob's pod, rate-limited off b1, does not spill onto alice's or the
        // shared accounts.
        m.rotate("pb1", None, true, t0() + Duration::hours(1), t0());
        assert_eq!(slot_of(&m, "pb1"), None);
        for p in ["pa1", "pu1"] {
            assert_ne!(owner_of_lease(&m, p).as_deref(), Some("bob"));
        }
    }

    #[test]
    fn unowned_pods_share_unowned_accounts_unless_owners_required() {
        let mut m = owners_mgr();
        m.register_owned_pod("pu2", None);
        m.reconcile(t0());
        // s1 holds 4: both unowned pods on it, never on an owned account.
        assert_eq!(slot_of(&m, "pu1").as_deref(), Some("s1"));
        assert_eq!(slot_of(&m, "pu2").as_deref(), Some("s1"));
        assert_eq!(
            m.use_slot("pu1", "a2", t0()),
            Err(LeaseError::UnknownSlot("a2".into()))
        );
        // Without unowned accounts an unowned pod waits.
        m.remove_secret("secret-s1");
        m.reconcile(t0());
        assert_eq!(slot_of(&m, "pu1"), None);
        assert_eq!(m.unassigned_reason("pu1"), "no accounts configured");

        // With CSWAP_REQUIRE_OWNER nothing is leased to unowned pods, and a
        // lease they held is withdrawn.
        let mut m = owners_mgr();
        m.reconcile(t0());
        assert_eq!(slot_of(&m, "pu1").as_deref(), Some("s1"));
        m.set_require_owner(true);
        let changes = m.reconcile(t0());
        assert!(changes.contains(&Change {
            pod: "pu1".into(),
            account_uuid: None
        }));
        assert_eq!(slot_of(&m, "pu1"), None);
        assert_eq!(
            m.use_slot("pu1", "s1", t0()),
            Err(LeaseError::UnknownSlot("s1".into()))
        );
        assert!(m.unassigned_reason("pu1").contains("no owner"));
        // Owned pods are unaffected.
        assert_eq!(slot_of(&m, "pa1").as_deref(), Some("a1"));
        assert_eq!(slot_of(&m, "pb1").as_deref(), Some("b1"));
    }

    #[test]
    fn rotation_and_cooldown_stay_within_the_owner() {
        let mut m = owners_mgr();
        m.reconcile(t0());
        assert_eq!(slot_of(&m, "pa1").as_deref(), Some("a1"));
        // A manual move goes to alice's other primary.
        m.rotate("pa1", None, false, t0(), t0());
        assert_eq!(slot_of(&m, "pa1").as_deref(), Some("a2"));
        // Rate limits: a2, then a1, cool; alice falls back to her own
        // fallback, never to bob's or the shared account.
        let reset = t0() + Duration::minutes(30);
        m.rotate("pa1", Some("uuid-a2"), true, reset, t0());
        assert_eq!(slot_of(&m, "pa1").as_deref(), Some("a1"));
        m.rotate("pa1", Some("uuid-a1"), true, reset, t0());
        assert_eq!(slot_of(&m, "pa1").as_deref(), Some("afb"));
        // A manual move with nowhere else in alice's pool stays put.
        assert!(m.rotate("pa1", None, false, t0(), t0()).is_empty());
        assert_eq!(slot_of(&m, "pa1").as_deref(), Some("afb"));
        m.rotate("pa1", Some("uuid-afb"), true, reset, t0());
        assert_eq!(slot_of(&m, "pa1"), None, "alice is exhausted: she waits");
        assert_eq!(slot_of(&m, "pb1").as_deref(), Some("b1"));
        assert_eq!(m.pods_on("uuid-b1"), vec!["pb1".to_string()]);
        assert_eq!(m.pods_on("uuid-s1"), vec!["pu1".to_string()]);
        // Cooling alice's accounts touched nobody else's.
        assert!(m.account("uuid-b1").unwrap().cooldown_until.is_none());
        assert!(m.account("uuid-s1").unwrap().cooldown_until.is_none());
        // After the reset she returns to her own primary.
        m.reconcile(reset + Duration::seconds(1));
        assert_eq!(owner_of_lease(&m, "pa1").as_deref(), Some("alice"));
        assert!(!m.lease_of("pa1").unwrap().is_fallback);
    }

    #[test]
    fn fallback_recovery_waits_for_the_owners_own_primary() {
        let mut m = mgr(
            vec![
                owned("a1", "alice", 10, false, 1),
                owned("afb", "alice", 1, true, 1),
                owned("b1", "bob", 1, false, 4),
            ],
            &[],
        );
        m.register_owned_pod("pa1", Some("alice"));
        m.cool("uuid-a1", t0() + Duration::minutes(5));
        m.reconcile(t0());
        assert_eq!(slot_of(&m, "pa1").as_deref(), Some("afb"));
        // bob's primary is free, but not alice's: she stays on her fallback.
        assert!(m.reconcile(t0() + Duration::minutes(1)).is_empty());
        m.reconcile(t0() + Duration::minutes(6));
        assert_eq!(slot_of(&m, "pa1").as_deref(), Some("a1"));
    }

    #[test]
    fn a_changed_owner_label_moves_the_lease() {
        let mut m = owners_mgr();
        m.reconcile(t0());
        assert_eq!(slot_of(&m, "pa1").as_deref(), Some("a1"));
        // The pod now belongs to bob.
        m.register_owned_pod("pa1", Some("bob"));
        m.reconcile(t0());
        assert_eq!(slot_of(&m, "pa1").as_deref(), Some("b1"));
        // The account is handed to carol: bob's pods leave it.
        let mut b1 = owned("b1", "carol", 1, false, 4);
        b1.secret_name = "secret-b1".into();
        m.upsert_account(b1);
        m.reconcile(t0());
        assert_eq!(slot_of(&m, "pa1"), None);
        assert_eq!(slot_of(&m, "pb1"), None);
        // A pod re-registered without a label keeps the owner it had.
        m.register_pod("pb1");
        assert_eq!(m.pod_owner("pb1"), Some("bob"));
    }

    #[test]
    fn another_owners_slot_reads_like_a_missing_one() {
        let mut m = owners_mgr();
        let theirs = m.use_slot("pb1", "a2", t0()).unwrap_err().to_string();
        let missing = m.use_slot("pb1", "nope-x", t0()).unwrap_err().to_string();
        assert_eq!(theirs.replace("a2", "?"), missing.replace("nope-x", "?"));
    }

    #[test]
    fn slot_names_resolve_within_the_pods_owner() {
        // alice and bob both name a slot "main"; alice's uuid sorts first.
        let mut a = owned("main", "alice", 10, false, 4);
        a.account_uuid = "uuid-0-alice".into();
        a.secret_name = "secret-alice-main".into();
        let mut b = owned("main", "bob", 10, false, 4);
        b.account_uuid = "uuid-1-bob".into();
        b.secret_name = "secret-bob-main".into();
        let mut m = mgr(vec![a, b], &[]);
        m.register_owned_pod("pb1", Some("bob"));
        m.use_slot("pb1", "main", t0()).unwrap();
        assert_eq!(owner_of_lease(&m, "pb1").as_deref(), Some("bob"));
        // A restart restores bob's own "main".
        m.register_owned_pod("pb2", Some("bob"));
        m.restore_lease("pb2", "main", t0());
        assert_eq!(owner_of_lease(&m, "pb2").as_deref(), Some("bob"));
        assert!(m.reconcile(t0()).is_empty());
    }

    #[test]
    fn taken_back_leases_are_withdrawn_but_exhausted_ones_are_not() {
        let mut m = owners_mgr();
        m.reconcile(t0());
        // Cooling: released, not withdrawn (the agent keeps its files).
        m.rotate("pb1", None, true, t0() + Duration::hours(1), t0());
        assert_eq!(slot_of(&m, "pb1"), None);
        assert!(!m.withdrawn("pb1"));
        // Relabelled pod: withdrawn.
        m.register_owned_pod("pa1", Some("carol"));
        m.reconcile(t0());
        assert!(m.withdrawn("pa1"));
        // require_owner: withdrawn.
        m.set_require_owner(true);
        m.reconcile(t0());
        assert!(m.withdrawn("pu1"));
        // An annotation naming another owner's slot after a restart.
        let mut m = owners_mgr();
        m.restore_lease("pb1", "a1", t0());
        assert!(m.withdrawn("pb1"));
        // A new lease clears it.
        m.reconcile(t0());
        assert_eq!(slot_of(&m, "pb1").as_deref(), Some("b1"));
        assert!(!m.withdrawn("pb1"));
    }

    #[test]
    fn duplicate_uuid_with_another_owner_fails_closed() {
        let mut m = owners_mgr();
        m.reconcile(t0());
        assert_eq!(slot_of(&m, "pu1").as_deref(), Some("s1"));
        // alice's re-export of the shared login sorts after the old Secret.
        let mut dup = owned("alice-1", "alice", 1, false, 4);
        dup.account_uuid = "uuid-s1".into();
        dup.secret_name = "secret-zz-alice-1".into();
        assert!(!m.upsert_account(dup.clone()));
        assert_eq!(m.owner_conflict("uuid-s1"), Some("secret-zz-alice-1"));
        m.reconcile(t0());
        // Nobody holds it: not the unowned pod, not alice's.
        assert!(m.pods_on("uuid-s1").is_empty());
        assert!(m.withdrawn("pu1"));
        assert!(m.unassigned_reason("pu1").contains("held back"));
        let st = m.status(t0());
        let s1 = st.accounts.iter().find(|a| a.slot_name == "s1").unwrap();
        assert!(!s1.available);
        assert!(
            s1.last_error
                .as_deref()
                .unwrap()
                .contains("secret-zz-alice-1")
        );
        // In the other name order too.
        let mut m2 = owners_mgr();
        dup.secret_name = "secret-a-alice-1".into();
        assert!(m2.upsert_account(dup));
        assert_eq!(m2.owner_conflict("uuid-s1"), Some("secret-s1"));
        // Deleting the old Secret resolves it: the account is alice's.
        m.remove_secret("secret-s1");
        assert_eq!(m.owner_conflict("uuid-s1"), None);
        assert_eq!(
            m.account("uuid-s1").unwrap().owner.as_deref(),
            Some("alice")
        );
        m.register_owned_pod("pa9", Some("alice"));
        m.reconcile(t0());
        assert_eq!(slot_of(&m, "pa9").as_deref(), Some("alice-1"));
        assert_eq!(slot_of(&m, "pu1"), None);
    }

    #[test]
    fn a_same_owner_duplicate_comes_back_when_the_winner_goes() {
        let mut m = LeaseManager::new();
        m.upsert_account(acct("a", 10, false, 4));
        let mut dup = acct("a", 10, false, 4);
        dup.secret_name = "secret-z".into();
        dup.slot_name = "z".into();
        assert!(!m.upsert_account(dup));
        assert_eq!(m.owner_conflict("uuid-a"), None);
        m.remove_secret("secret-a");
        assert_eq!(m.account("uuid-a").unwrap().slot_name, "z");
    }

    #[test]
    fn a_pods_pool_counts_only_its_owner() {
        let mut m = owners_mgr();
        m.reconcile(t0());
        let p = m.status_for_pod("pb1", t0()).pool.unwrap();
        assert_eq!((p.accounts, p.pods_leased, p.pods_waiting), (1, 1, 0));
        let p = m.status_for_pod("pu1", t0()).pool.unwrap();
        assert_eq!((p.accounts, p.pods_leased), (1, 1));
        // The operator still sees everything.
        assert_eq!(m.status(t0()).pool.unwrap().accounts, 5);
    }

    #[test]
    fn operator_status_shows_owner_and_pod_view_hides_it() {
        let mut m = owners_mgr();
        m.reconcile(t0());
        let full = m.status(t0());
        let owner = |slot: &str| {
            full.accounts
                .iter()
                .find(|a| a.slot_name == slot)
                .unwrap()
                .owner
                .clone()
        };
        assert_eq!(owner("a1").as_deref(), Some("alice"));
        assert_eq!(owner("b1").as_deref(), Some("bob"));
        assert_eq!(owner("s1"), None);
        let v = m.status_for_pod("pa1", t0());
        assert_eq!(v.accounts.len(), 1);
        assert_eq!(v.accounts[0].owner, None);
        let text = serde_json::to_string(&v).unwrap();
        assert!(!text.contains("bob") && !text.contains("owner"), "{text}");
    }
}
