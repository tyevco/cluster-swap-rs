use std::sync::Arc;

use anyhow::{Context, Result, bail};
use clap::Parser;
use cluster_k8s_auth::{AuthMode, KubeReviewer, Verifier};
use cluster_swap_controller::config::Config;
use cluster_swap_controller::state::Shared;
use cluster_swap_controller::{k8s_store, refresher, server};
use tokio::sync::watch;

#[tokio::main]
async fn main() -> Result<()> {
    // kube and the OAuth refresh both use rustls, which panics on the first
    // TLS connection when more than one crypto backend is compiled in, as
    // here: pick one.
    let _ = rustls::crypto::aws_lc_rs::default_provider().install_default();
    tracing_subscriber::fmt()
        .with_env_filter(
            tracing_subscriber::EnvFilter::try_from_default_env()
                .unwrap_or_else(|_| "info,kube=warn".into()),
        )
        .init();
    let cfg = Config::parse();
    let client = kube::Client::try_default()
        .await
        .context("connecting to the Kubernetes API")?;
    let namespace = cfg
        .namespace
        .clone()
        .unwrap_or_else(|| client.default_namespace().to_owned());
    let listen = cfg.listen;
    let auth = if cfg.insecure_no_auth {
        tracing::warn!("--insecure-no-auth: every caller is the operator");
        Verifier::insecure()
    } else {
        match cfg.auth_mode {
            AuthMode::K8s => Verifier::k8s(
                cfg.token.clone(),
                Arc::new(KubeReviewer(client.clone())),
                &cfg.token_audience,
                &cfg.worker_service_account,
            ),
            AuthMode::Shared => match cfg.token.clone() {
                Some(t) if !t.is_empty() => Verifier::shared(t),
                _ => bail!(
                    "--auth shared needs CLUSTER_SWAP_TOKEN (or pass --insecure-no-auth for local testing)"
                ),
            },
        }
    };
    tracing::info!(
        namespace,
        pods = cfg.pod_selector,
        auth = %cfg.auth_mode,
        audience = cfg.token_audience,
        owner_label = cfg.pod_owner_label,
        require_owner = cfg.require_owner,
        "starting cluster-swap-controller"
    );
    let shared = Shared::new(cfg, auth, namespace, Some(client.clone()));

    let (ready_tx, ready_rx) = watch::channel(false);
    tokio::spawn(k8s_store::watch_secrets(
        shared.clone(),
        client.clone(),
        ready_tx,
    ));
    tokio::spawn(k8s_store::watch_pods(shared.clone(), client, ready_rx));
    tokio::spawn(refresher::run_ticker(shared.clone()));

    let listener = tokio::net::TcpListener::bind(listen)
        .await
        .with_context(|| format!("binding {listen}"))?;
    tracing::info!(%listen, "serving");
    axum::serve(listener, server::router(shared))
        .with_graceful_shutdown(shutdown())
        .await?;
    Ok(())
}

async fn shutdown() {
    #[cfg(unix)]
    {
        let mut term = tokio::signal::unix::signal(tokio::signal::unix::SignalKind::terminate())
            .expect("SIGTERM handler");
        tokio::select! {
            _ = tokio::signal::ctrl_c() => {}
            _ = term.recv() => {}
        }
    }
    #[cfg(not(unix))]
    let _ = tokio::signal::ctrl_c().await;
    tracing::info!("shutting down");
}
