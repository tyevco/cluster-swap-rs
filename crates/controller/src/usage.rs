//! The usage poller: reads every healthy account's 5-hour and weekly usage
//! (`cswap_core`'s usage API client) and hands it to the lease manager, whose
//! near-limit rule then picks those accounts last and moves pods off them
//! before they run out ([`crate::lease_manager`], "Near the limit").
//!
//! Accounts are read one at a time, with the access token the controller
//! already holds (never refreshed here: the refresher is the only one that
//! does). A failed read keeps the last one.

use std::sync::Arc;

use chrono::Utc;
use cswap_core::oauth::{OAuthClient, extract_access_token};
use serde_json::Value;

use crate::lease_manager::Usage;
use crate::state::Shared;

pub async fn run_poller(shared: Arc<Shared>) {
    let secs = shared.cfg.usage_poll_secs;
    if secs == 0 {
        tracing::info!("usage polling off (USAGE_POLL_SECS=0): no proactive moves");
        return;
    }
    // The first pass once the account Secrets are in (a minute after start),
    // not at once: at start no account is known yet, and nothing would be
    // read for a whole interval.
    let period = std::time::Duration::from_secs(secs);
    let first = tokio::time::Instant::now() + period.min(std::time::Duration::from_secs(60));
    let mut every = tokio::time::interval_at(first, period);
    every.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
    loop {
        every.tick().await;
        poll(&shared).await;
    }
}

/// A usage API result's percent for one window (`{"five_hour": {"pct": 98.0}}`).
pub fn window_pct(usage: &Value, key: &str) -> Option<u8> {
    let pct = usage.get(key)?.get("pct")?.as_f64()?;
    pct.is_finite().then(|| pct.round().clamp(0.0, 255.0) as u8)
}

/// One pass over every healthy account, then a reconcile so near-limit
/// moves happen at once.
pub async fn poll(shared: &Arc<Shared>) {
    let accounts: Vec<(String, String, String)> = {
        let st = shared.lock();
        st.leases
            .accounts()
            .filter(|a| a.token_healthy)
            .map(|a| {
                (
                    a.account_uuid.clone(),
                    a.slot_name.clone(),
                    a.credentials_json.clone(),
                )
            })
            .collect()
    };
    for (uuid, slot, credentials) in accounts {
        let Some(token) = extract_access_token(&credentials) else {
            continue;
        };
        let read = tokio::task::spawn_blocking(move || {
            let env = cswap_core::Env::from_process();
            OAuthClient::new(&env).fetch_usage(&token)
        })
        .await
        .ok()
        .flatten();
        let Some(read) = read else {
            tracing::debug!(%slot, "usage read failed; keeping the last one");
            continue;
        };
        let usage = Usage {
            five_hour: window_pct(&read, "five_hour"),
            seven_day: window_pct(&read, "seven_day"),
        };
        let mut st = shared.lock();
        let was = st.leases.near(&uuid);
        let now_near = st.leases.set_usage(&uuid, usage);
        if now_near != was {
            tracing::info!(
                %slot,
                five_hour = ?usage.five_hour,
                seven_day = ?usage.seven_day,
                near = now_near,
                "account usage crossed the near-limit threshold"
            );
        }
    }
    let fx = {
        let mut st = shared.lock();
        shared.settle(&mut st, Vec::new(), Utc::now())
    };
    shared.publish(fx).await;
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    #[test]
    fn reads_window_percent() {
        let u = json!({"five_hour": {"pct": 41.6}, "seven_day": {"pct": 98.0}, "spend": {}});
        assert_eq!(window_pct(&u, "five_hour"), Some(42));
        assert_eq!(window_pct(&u, "seven_day"), Some(98));
        assert_eq!(
            window_pct(&json!({"five_hour": {"pct": null}}), "five_hour"),
            None
        );
        assert_eq!(window_pct(&json!({}), "seven_day"), None);
    }
}
