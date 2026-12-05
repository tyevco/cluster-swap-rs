use std::net::SocketAddr;
use std::path::PathBuf;
use std::sync::Arc;

use clap::Parser;
use cluster_github_broker::github::App;
use cluster_github_broker::server::{AppState, router};

#[derive(Parser)]
#[command(name = "cluster-github-broker", version, about)]
struct Config {
    #[arg(long, env = "LISTEN", default_value = "0.0.0.0:9490")]
    listen: SocketAddr,
    /// Bearer token pods present.
    #[arg(long, env = "GITHUB_BROKER_TOKEN", hide_env_values = true)]
    token: String,
    /// The GitHub App's numeric id (its settings page, "App ID").
    #[arg(long, env = "GITHUB_APP_ID")]
    app_id: u64,
    /// The App's private key (PEM), as downloaded from its settings page.
    #[arg(long, env = "GITHUB_APP_PRIVATE_KEY_FILE")]
    private_key_file: PathBuf,
    /// The account or org used when a pod doesn't name one.
    #[arg(long, env = "GITHUB_DEFAULT_OWNER")]
    default_owner: Option<String>,
    /// GitHub's API (GitHub Enterprise Server: https://<host>/api/v3).
    #[arg(long, env = "GITHUB_API_URL", default_value = "https://api.github.com")]
    api: String,
}

#[tokio::main]
async fn main() -> anyhow::Result<()> {
    // reqwest's rustls needs one crypto provider picked when several are built in.
    let _ = rustls::crypto::aws_lc_rs::default_provider().install_default();
    tracing_subscriber::fmt()
        .with_env_filter(
            tracing_subscriber::EnvFilter::try_from_default_env().unwrap_or_else(|_| "info".into()),
        )
        .init();
    let cfg = Config::parse();
    let pem = std::fs::read(&cfg.private_key_file)?;
    let app = App::new(cfg.app_id, &pem, &cfg.api, cfg.default_owner.clone())?;
    let state = Arc::new(AppState {
        app,
        token: cfg.token,
    });
    let listener = tokio::net::TcpListener::bind(cfg.listen).await?;
    tracing::info!(addr = %cfg.listen, app_id = cfg.app_id, default_owner = ?cfg.default_owner, "listening");
    axum::serve(listener, router(state)).await?;
    Ok(())
}
