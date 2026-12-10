//! The `cswap` / `cswap-agent` command line.

use anyhow::{Context, Result, bail};
use chrono::{DateTime, Utc};
use clap::{Parser, Subcommand};
use cluster_swap_proto::{
    ClusterStatus, LeaseResponse, REASON_MANUAL, REASON_RATE_LIMIT, RotateRequest,
};

use crate::client::{Client, Token};
use crate::{daemon, export};

#[derive(Debug, Parser)]
#[command(
    name = "cswap",
    version,
    about = "Claude account leases from cluster-swap-controller"
)]
pub struct Cli {
    /// Controller base URL.
    #[arg(
        long,
        env = "CLUSTER_SWAP_URL",
        default_value = "http://cluster-swap-controller:9488",
        global = true
    )]
    pub url: String,

    /// Bearer token for the controller (the operator's; tests). In a worker
    /// pod use --token-file instead.
    #[arg(
        long,
        env = "CLUSTER_SWAP_TOKEN",
        hide_env_values = true,
        global = true
    )]
    pub token: Option<String>,

    /// File holding the pod's projected ServiceAccount token (audience
    /// `cluster-swap`), re-read on every request. Wins over --token.
    #[arg(long, env = "CLUSTER_SWAP_TOKEN_FILE", global = true)]
    pub token_file: Option<std::path::PathBuf>,

    /// This pod's name (defaults to $POD_NAME, then $HOSTNAME).
    #[arg(long, global = true)]
    pub pod: Option<String>,

    #[command(subcommand)]
    pub command: Command,
}

#[derive(Debug, Subcommand)]
pub enum Command {
    /// Hold the lease stream and keep Claude Code's files on the leased account.
    Daemon,
    /// Show the account pool and leases.
    Status {
        #[arg(long)]
        json: bool,
    },
    /// Move this pod to the next available account (no cooldown).
    Next,
    /// Pin this pod to a slot.
    Use { slot: String },
    /// Report a rate limit: cool the current account cluster-wide and move.
    ReportLimit {
        /// When the limit resets (RFC 3339).
        #[arg(long)]
        reset_at: Option<DateTime<Utc>>,
    },
    /// Print a Kubernetes Secret for the account Claude Code is logged in to
    /// on this machine (pipe to `kubectl apply -f -`).
    ExportK8sSecret(export::ExportArgs),
}

fn pod_name(cli: &Cli) -> Result<String> {
    cli.pod
        .clone()
        .or_else(|| std::env::var("POD_NAME").ok())
        .or_else(|| std::env::var("HOSTNAME").ok())
        .filter(|p| !p.is_empty())
        .context("cannot tell this pod's name: pass --pod or set POD_NAME")
}

pub async fn run(cli: Cli) -> Result<()> {
    if let Command::ExportK8sSecret(args) = &cli.command {
        return export::run(args);
    }
    let client = Client::new(
        &cli.url,
        Token::from_options(cli.token_file.clone(), cli.token.clone()),
    )?;
    match &cli.command {
        Command::Daemon => {
            let pod = pod_name(&cli)?;
            // A credential write runs on a blocking thread and is an atomic
            // rename, so stopping mid-event leaves either file, never half.
            tokio::select! {
                r = daemon::run(client, pod) => r,
                () = crate::shutdown_signal() => {
                    tracing::info!("shutting down");
                    Ok(())
                }
            }
        }
        Command::Status { json } => {
            let status = client.status().await?;
            let pod = pod_name(&cli).ok();
            if *json {
                println!("{}", serde_json::to_string_pretty(&status)?);
            } else {
                print!("{}", render_status(&status, pod.as_deref()));
            }
            Ok(())
        }
        Command::Next => {
            let req = RotateRequest {
                reason: Some(REASON_MANUAL.into()),
                ..Default::default()
            };
            report(client.rotate(&pod_name(&cli)?, &req).await?)
        }
        Command::Use { slot } => report(client.use_slot(&pod_name(&cli)?, slot).await?),
        Command::ReportLimit { reset_at } => {
            // Name the account Claude Code is actually on, so a late report
            // after the pod already moved cools nothing.
            let live = tokio::task::spawn_blocking(|| {
                crate::writer::Writer::from_process().live_account_uuid()
            })
            .await?;
            let req = RotateRequest {
                current_account_uuid: live,
                reset_at: *reset_at,
                reason: Some(REASON_RATE_LIMIT.into()),
            };
            report(client.rotate(&pod_name(&cli)?, &req).await?)
        }
        Command::ExportK8sSecret(_) => unreachable!(),
    }
}

fn report(r: LeaseResponse) -> Result<()> {
    match r.lease {
        Some(l) => {
            println!(
                "now on {}{}{}",
                l.slot_name,
                if l.is_fallback { " (fallback)" } else { "" },
                if l.pinned { " (pinned)" } else { "" }
            );
            Ok(())
        }
        None => bail!("no account is available right now"),
    }
}

pub fn render_status(s: &ClusterStatus, pod: Option<&str>) -> String {
    use std::fmt::Write;
    let mine = pod
        .and_then(|p| s.leases.iter().find(|l| l.pod == p))
        .map(|l| l.account_uuid.as_str());
    // The owner column appears only when some account has an owner (the
    // operator's view of a pool with owned seats); a pod's view has none.
    let owners = s.accounts.iter().any(|a| a.owner.is_some());
    let owner_col = |o: Option<&str>| {
        if owners {
            format!("{:<16} ", o.unwrap_or("-"))
        } else {
            String::new()
        }
    };
    let mut out = String::new();
    let _ = writeln!(
        out,
        "  {:<20} {}{:<8} {:>4} {:>9}  {:<10} STATE",
        "SLOT",
        if owners {
            format!("{:<16} ", "OWNER")
        } else {
            String::new()
        },
        "KIND",
        "PRIO",
        "PODS",
        "TOKEN"
    );
    for a in &s.accounts {
        let state = if let Some(t) = a.cooldown_until {
            format!("cooling until {}", t.format("%Y-%m-%d %H:%M UTC"))
        } else if !a.token_healthy {
            format!("unhealthy: {}", a.last_error.as_deref().unwrap_or("?"))
        } else if a.available {
            "available".into()
        } else {
            "full".into()
        };
        let token = match a.token_expires_at {
            Some(t) => {
                let mins = (t - s.generated_at).num_minutes();
                if mins < 0 {
                    "expired".into()
                } else {
                    format!("{}h{:02}m", mins / 60, mins % 60)
                }
            }
            None => "-".into(),
        };
        let _ = writeln!(
            out,
            "{} {:<20} {}{:<8} {:>4} {:>4}/{:<4}  {:<10} {}",
            if Some(a.account_uuid.as_str()) == mine {
                "*"
            } else {
                " "
            },
            a.slot_name,
            owner_col(a.owner.as_deref()),
            if a.is_fallback { "fallback" } else { "primary" },
            a.priority,
            a.active_pods,
            a.max_pods,
            token,
            state
        );
    }
    if !s.unassigned_pods.is_empty() {
        let _ = writeln!(
            out,
            "\nwaiting for an account: {}",
            s.unassigned_pods.join(", ")
        );
    }
    if s.fallback_active {
        let _ = writeln!(out, "\nfallback accounts in use");
    }
    if let Some(p) = &s.pool {
        let _ = writeln!(
            out,
            "\npool: {} accounts ({} available, {} cooling, {} unhealthy); {} pods leased, {} waiting",
            p.accounts, p.available, p.cooling, p.unhealthy, p.pods_leased, p.pods_waiting
        );
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;
    use chrono::TimeZone;
    use cluster_swap_proto::{AccountStatus, PodLease};

    #[test]
    fn status_marks_this_pods_account() {
        let t = Utc.timestamp_opt(1_800_000_000, 0).unwrap();
        let acct = |n: &str, fb: bool| AccountStatus {
            slot_name: n.into(),
            account_uuid: format!("u-{n}"),
            email: None,
            priority: 10,
            is_fallback: fb,
            max_pods: 2,
            active_pods: 1,
            cooldown_until: None,
            token_healthy: true,
            token_expires_at: Some(t + chrono::Duration::minutes(90)),
            available: true,
            last_error: None,
            owner: None,

            five_hour_pct: None,

            seven_day_pct: None,

            near_limit: false,
        };
        let s = ClusterStatus {
            generated_at: t,
            accounts: vec![acct("a", false), acct("fb", true)],
            leases: vec![PodLease {
                pod: "p1".into(),
                slot_name: "fb".into(),
                account_uuid: "u-fb".into(),
                is_fallback: true,
                pinned: false,
                assigned_at: t,
            }],
            unassigned_pods: vec![],
            fallback_active: true,
            pool: None,
        };
        let out = render_status(&s, Some("p1"));
        let fb_line = out.lines().find(|l| l.contains(" fb ")).unwrap();
        assert!(fb_line.starts_with('*'), "{out}");
        assert!(fb_line.contains("1h30m"));
        assert!(out.contains("fallback accounts in use"));
        assert!(!out.contains("OWNER"), "no owners, no column: {out}");

        let mut owned = s.clone();
        owned.accounts[0].owner = Some("alice".into());
        let out = render_status(&owned, None);
        assert!(out.lines().next().unwrap().contains("OWNER"), "{out}");
        let a_line = out.lines().find(|l| l.contains(" a ")).unwrap();
        assert!(a_line.contains("alice"), "{out}");
        let fb_line = out.lines().find(|l| l.contains(" fb ")).unwrap();
        assert!(fb_line.contains(" - "), "{out}");
    }
}
