//! `cswap-agent daemon`: hold the lease stream open and write every
//! assignment.
//!
//! The credential a pod receives has no refresh token: the controller is the
//! only refresher, and pushes a new access token well before the old one
//! expires. A pod's Claude Code therefore cannot refresh on its own, and
//! there is nothing to report back.
//!
//! An `Unassigned` event normally leaves the files alone (the account is
//! only cooling or full); one with `revoke` set means the lease was taken
//! back because the pod may no longer hold that account, and the daemon
//! removes the credential.

use std::time::Duration;

use anyhow::Result;
use cluster_swap_proto::{LEASE_EVENT, LeaseEvent};
use futures::StreamExt;

use crate::client::{Client, SseParser};
use crate::writer::Writer;

const BACKOFF_MIN: Duration = Duration::from_secs(1);
const BACKOFF_MAX: Duration = Duration::from_secs(30);
/// The controller sends an SSE keep-alive every 15 s: a stream silent for
/// this long is dead, and the daemon reconnects.
const STREAM_IDLE: Duration = Duration::from_secs(60);

pub async fn run(client: Client, pod: String) -> Result<()> {
    let mut backoff = BACKOFF_MIN;
    loop {
        match stream_once(&client, &pod).await {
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

async fn stream_once(client: &Client, pod: &str) -> Result<()> {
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
                Ok(lease) => handle(lease).await,
                Err(e) => tracing::warn!(error = %e, "undecodable lease event"),
            }
        }
    }
    Ok(())
}

async fn handle(ev: LeaseEvent) {
    match ev {
        LeaseEvent::Assigned {
            slot_name,
            account_uuid: _,
            is_fallback,
            credentials_json,
            oauth_account_json,
        } => {
            let result = tokio::task::spawn_blocking(move || {
                Writer::from_process().apply(&credentials_json, &oauth_account_json)
            })
            .await;
            match result {
                Ok(Ok(written)) => {
                    tracing::info!(
                        slot = slot_name,
                        fallback = is_fallback,
                        credentials = written.credentials,
                        config = written.config,
                        "lease installed"
                    );
                }
                Ok(Err(e)) => tracing::error!(slot = slot_name, error = %e, "writing lease failed"),
                Err(e) => tracing::error!(error = %e, "writer task panicked"),
            }
        }
        LeaseEvent::Unassigned {
            reason,
            revoke: false,
        } => {
            tracing::warn!(reason, "no account available; keeping the current files");
        }
        LeaseEvent::Unassigned {
            reason,
            revoke: true,
        } => {
            // The pod may no longer hold the account it has: remove it.
            let result = tokio::task::spawn_blocking(move || Writer::from_process().revoke()).await;
            match result {
                Ok(Ok(written)) => tracing::warn!(
                    reason,
                    credentials = written.credentials,
                    config = written.config,
                    "lease withdrawn; credential removed"
                ),
                Ok(Err(e)) => {
                    tracing::error!(reason, error = %e, "removing withdrawn lease failed")
                }
                Err(e) => tracing::error!(error = %e, "writer task panicked"),
            }
        }
    }
}
