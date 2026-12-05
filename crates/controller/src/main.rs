use anyhow::{Context, Result, bail};
use clap::Parser;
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
    if cfg.token.is_none() && !cfg.insecure_no_auth {
        bail!("set CLUSTER_SWAP_TOKEN (or pass --insecure-no-auth for local testing)");
    }
    let client = kube::Client::try_default()
        .await
        .context("connecting to the Kubernetes API")?;
    let namespace = cfg
        .namespace
        .clone()
        .unwrap_or_else(|| client.default_namespace().to_owned());
    let listen = cfg.listen;
    tracing::info!(
        namespace,
        pods = cfg.pod_selector,
        "starting cluster-swap-controller"
    );
    let shared = Shared::new(cfg, namespace, Some(client.clone()));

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
