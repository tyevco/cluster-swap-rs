//! The single-writer OAuth refresh, the periodic tick, and adoption of a
//! token a pod refreshed on its own.
//!
//! Refresh tokens are single-use: a refresh returns a new one and spends the
//! old. Two processes refreshing the same account therefore race, and the
//! loser holds a dead token (`invalid_grant`). The controller avoids that by
//! being the only refresher, and by refreshing `refresh_ahead_secs` before
//! expiry, well before Claude Code's own 5-minute buffer, so a pod's Claude
//! Code never sees a token due for refresh.
//!
//! The refresh itself is `cswap_core::oauth::OAuthClient`'s (endpoint, client
//! id, reply parsing and error classes as claude-swap maintains them). It is
//! synchronous, so it runs on the blocking pool.
//!
//! Order after a successful refresh: the new credential goes into memory
//! first (the old refresh token is already spent, so this copy is the only
//! live one), then out to the leased pods, then into the Secret. A failed
//! Secret patch is retried each tick (`dirty_secrets`).

use std::sync::Arc;

use chrono::{Duration, Utc};
use cluster_swap_proto as proto;
use cswap_core::oauth::{OAuthClient, REFRESH_TIMEOUT};

use crate::state::{Effects, Shared, credentials_patch, last_error_patch, newer};

/// Refresh errors that a retry cannot fix; the account needs a new login.
const PERMANENT_ERRORS: &[&str] = &["invalid_grant", "invalid_client", "no_refresh_token"];

pub async fn run_ticker(shared: Arc<Shared>) {
    let mut every =
        tokio::time::interval(std::time::Duration::from_secs(shared.cfg.tick_secs.max(1)));
    every.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
    loop {
        every.tick().await;
        tick(&shared).await;
    }
}

/// One pass: start the refreshes that are due, retry Secret patches that
/// failed, and reconcile (cooldowns expire with time).
pub async fn tick(shared: &Arc<Shared>) {
    let now = Utc::now();
    let ahead = Duration::seconds(shared.cfg.refresh_ahead_secs);
    let (due, mut fx) = {
        let mut st = shared.lock();
        let due: Vec<(String, String)> = st
            .leases
            .accounts()
            .filter(|a| a.token_healthy)
            .filter(|a| a.token_expires_at.is_some_and(|t| t - now < ahead))
            .filter(|a| !st.refreshing.contains(&a.account_uuid))
            .filter(|a| {
                st.retry_after
                    .get(&a.account_uuid)
                    .is_none_or(|t| *t <= now)
            })
            .map(|a| (a.account_uuid.clone(), a.credentials_json.clone()))
            .collect();
        for (uuid, _) in &due {
            st.refreshing.insert(uuid.clone());
        }
        let mut fx = shared.settle(&mut st, Vec::new(), now);
        let dirty: Vec<String> = st.dirty_secrets.drain().collect();
        for secret in dirty {
            if let Some(a) = st.leases.account_by_secret(&secret) {
                fx.secret_patches.push((
                    a.secret_name.clone(),
                    credentials_patch(&a.credentials_json),
                ));
            }
        }
        (due, fx)
    };
    for (uuid, credentials) in due {
        let shared = shared.clone();
        tokio::spawn(async move { refresh_one(shared, uuid, credentials).await });
    }
    shared.publish(std::mem::take(&mut fx)).await;
}

async fn refresh_one(shared: Arc<Shared>, uuid: String, credentials: String) {
    let outcome = tokio::task::spawn_blocking(move || {
        let env = cswap_core::Env::from_process();
        OAuthClient::new(&env).try_refresh_oauth_credentials(&credentials, REFRESH_TIMEOUT)
    })
    .await;
    let now = Utc::now();
    let fx = {
        let mut st = shared.lock();
        st.refreshing.remove(&uuid);
        let Some(account) = st.leases.account(&uuid).cloned() else {
            return;
        };
        let mut fx = Effects::default();
        match outcome {
            Ok(o) => match (o.credentials, o.error) {
                (Some(new), _) if proto::is_usable_credential(&new) => {
                    tracing::info!(slot = account.slot_name, "refreshed access token");
                    st.retry_after.remove(&uuid);
                    st.leases.set_credentials(&uuid, new.clone());
                    fx.wake.extend(st.leases.pods_on(&uuid));
                    fx.secret_patches
                        .push((account.secret_name.clone(), credentials_patch(&new)));
                }
                (_, Some(err)) if PERMANENT_ERRORS.contains(&err.as_str()) => {
                    tracing::error!(
                        slot = account.slot_name,
                        error = err,
                        "refresh failed permanently; the account needs a new login"
                    );
                    st.leases.mark_unhealthy(&uuid, &err);
                    fx.secret_patches
                        .push((account.secret_name.clone(), last_error_patch(Some(&err))));
                    let more = shared.settle(&mut st, Vec::new(), now);
                    fx.wake.extend(more.wake);
                    fx.pod_annotations.extend(more.pod_annotations);
                }
                (_, err) => {
                    let err = err.unwrap_or_else(|| "unusable credential".into());
                    tracing::warn!(
                        slot = account.slot_name,
                        error = err,
                        "refresh failed; will retry"
                    );
                    st.retry_after.insert(
                        uuid.clone(),
                        now + Duration::seconds(shared.cfg.refresh_retry_secs),
                    );
                }
            },
            Err(e) => {
                tracing::error!(slot = account.slot_name, error = %e, "refresh task panicked");
                st.retry_after.insert(
                    uuid.clone(),
                    now + Duration::seconds(shared.cfg.refresh_retry_secs),
                );
            }
        }
        fx
    };
    shared.publish(fx).await;
}

/// Outcome of a pod pushing a token it refreshed itself.
#[derive(Debug, PartialEq, Eq)]
pub enum SyncOutcome {
    Adopted,
    /// The controller's copy is the same or newer.
    Kept,
    UnknownAccount,
    Unusable,
}

/// Adopt a credential a pod's Claude Code refreshed on its own, when it is
/// newer than ours (by `expiresAt`). Its refresh spent the token we hold, so
/// the pod's copy is then the only live one and every pod on the account
/// must get it.
pub async fn sync_token(shared: &Arc<Shared>, uuid: &str, credentials: String) -> SyncOutcome {
    if !proto::is_usable_credential(&credentials) {
        return SyncOutcome::Unusable;
    }
    let fx = {
        let mut st = shared.lock();
        let Some(a) = st.leases.account(uuid).cloned() else {
            return SyncOutcome::UnknownAccount;
        };
        let incoming = proto::token_expires_at(&credentials);
        if a.credentials_json == credentials || !newer(incoming, a.token_expires_at) {
            return SyncOutcome::Kept;
        }
        tracing::info!(slot = a.slot_name, "adopted a token refreshed inside a pod");
        st.leases.set_credentials(uuid, credentials.clone());
        let mut fx = Effects::default();
        fx.wake.extend(st.leases.pods_on(uuid));
        fx.secret_patches
            .push((a.secret_name.clone(), credentials_patch(&credentials)));
        fx
    };
    shared.publish(fx).await;
    SyncOutcome::Adopted
}
