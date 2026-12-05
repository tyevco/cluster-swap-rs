//! `cswap-agent daemon`: hold the lease stream open, write every assignment,
//! and watch for a token the pod's Claude Code refreshed on its own.
//!
//! The controller refreshes tokens well before Claude Code's own buffer, so a
//! local refresh should not happen. If one does (a long-suspended pod, a
//! controller outage), that refresh spent the controller's refresh token, and
//! the pod's copy is the only live one: the watcher posts it to the
//! controller, which adopts it when it is newer and hands it to every pod on
//! the account.

use std::sync::{Arc, Mutex};
use std::time::Duration;

use anyhow::Result;
use cluster_swap_proto::{self as proto, LEASE_EVENT, LeaseEvent};
use futures::StreamExt;

use crate::client::{Client, SseParser};
use crate::writer::Writer;

const BACKOFF_MIN: Duration = Duration::from_secs(1);
const BACKOFF_MAX: Duration = Duration::from_secs(30);
const WATCH_EVERY: Duration = Duration::from_secs(5);
/// The controller sends an SSE keep-alive every 15 s: a stream silent for
/// this long is dead, and the daemon reconnects.
const STREAM_IDLE: Duration = Duration::from_secs(60);

/// What the agent last installed.
#[derive(Debug, Clone, Default)]
struct Installed {
    account_uuid: String,
    /// The credential file's content right after our write (or after the
    /// last change the watcher already handled).
    credentials: String,
}

pub async fn run(client: Client, pod: String) -> Result<()> {
    let installed: Arc<Mutex<Option<Installed>>> = Arc::default();
    tokio::spawn(watch_local_refresh(client.clone(), installed.clone()));

    let mut backoff = BACKOFF_MIN;
    loop {
        match stream_once(&client, &pod, &installed).await {
            Ok(()) => {
                tracing::warn!("lease stream ended; reconnecting");
                backoff = BACKOFF_MIN;
            }
            Err(e) => tracing::warn!(error = %e, retry_in = ?backoff, "lease stream failed"),
        }
        tokio::time::sleep(backoff).await;
        backoff = (backoff * 2).min(BACKOFF_MAX);
    }
}

async fn stream_once(
    client: &Client,
    pod: &str,
    installed: &Arc<Mutex<Option<Installed>>>,
) -> Result<()> {
    let resp = client.stream(pod).await?;
    tracing::info!(pod, "connected to controller");
    let mut body = resp.bytes_stream();
    let mut parser = SseParser::default();
    loop {
        let Some(chunk) = tokio::time::timeout(STREAM_IDLE, body.next())
            .await
            .map_err(|_| anyhow::anyhow!("no data from the controller for {STREAM_IDLE:?}"))?
        else {
            break;
        };
        for ev in parser.feed(&chunk?) {
            if ev.event != LEASE_EVENT {
                continue;
            }
            match serde_json::from_str::<LeaseEvent>(&ev.data) {
                Ok(lease) => handle(lease, installed).await,
                Err(e) => tracing::warn!(error = %e, "undecodable lease event"),
            }
        }
    }
    Ok(())
}

async fn handle(ev: LeaseEvent, installed: &Arc<Mutex<Option<Installed>>>) {
    match ev {
        LeaseEvent::Assigned {
            slot_name,
            account_uuid,
            is_fallback,
            credentials_json,
            oauth_account_json,
        } => {
            let uuid = account_uuid.clone();
            let result = tokio::task::spawn_blocking(move || {
                let w = Writer::from_process();
                let r = w.apply(&credentials_json, &oauth_account_json)?;
                let on_disk = w.read_credentials()?.unwrap_or_default();
                anyhow::Ok((r, on_disk))
            })
            .await;
            match result {
                Ok(Ok((written, on_disk))) => {
                    tracing::info!(
                        slot = slot_name,
                        fallback = is_fallback,
                        credentials = written.credentials,
                        config = written.config,
                        "lease installed"
                    );
                    *installed.lock().unwrap_or_else(|e| e.into_inner()) = Some(Installed {
                        account_uuid: uuid,
                        credentials: on_disk,
                    });
                }
                Ok(Err(e)) => tracing::error!(slot = slot_name, error = %e, "writing lease failed"),
                Err(e) => tracing::error!(error = %e, "writer task panicked"),
            }
        }
        LeaseEvent::Unassigned { reason } => {
            tracing::warn!(reason, "no account available; keeping the current files");
        }
    }
}

async fn watch_local_refresh(client: Client, installed: Arc<Mutex<Option<Installed>>>) {
    let mut every = tokio::time::interval(WATCH_EVERY);
    loop {
        every.tick().await;
        let Some(known) = installed.lock().unwrap_or_else(|e| e.into_inner()).clone() else {
            continue;
        };
        let read = tokio::task::spawn_blocking(|| {
            let w = Writer::from_process();
            (w.read_credentials().ok().flatten(), w.live_account_uuid())
        })
        .await;
        let Ok((Some(current), live_uuid)) = read else {
            continue;
        };
        if current == known.credentials {
            continue;
        }
        // Only a refresh of the leased account is ours to report: after a
        // manual `/login` to another account the file belongs to that one.
        let newer = matches!(
            (proto::token_expires_at(&current), proto::token_expires_at(&known.credentials)),
            (Some(a), Some(b)) if a > b
        ) || (proto::token_expires_at(&known.credentials).is_none()
            && proto::token_expires_at(&current).is_some());
        if live_uuid.as_deref() == Some(known.account_uuid.as_str())
            && newer
            && proto::is_usable_credential(&current)
        {
            match client
                .sync_token(&known.account_uuid, current.clone())
                .await
            {
                Ok(r) => tracing::info!(adopted = r.adopted, "reported a locally refreshed token"),
                Err(e) => {
                    tracing::warn!(error = %e, "reporting a locally refreshed token failed; will retry");
                    continue;
                }
            }
        }
        if let Some(i) = installed.lock().unwrap_or_else(|e| e.into_inner()).as_mut()
            && i.account_uuid == known.account_uuid
        {
            i.credentials = current;
        }
    }
}
