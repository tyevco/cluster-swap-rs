use std::net::SocketAddr;
use std::path::PathBuf;
use std::sync::Arc;

use anyhow::{Context, bail};
use clap::Parser;
use cluster_github_broker::github::{App, Apps, default_permissions};
use cluster_github_broker::server::{AppState, router};
use cluster_github_broker::shutdown;
use cluster_k8s_auth::{AuthMode, DEFAULT_WORKER_SERVICE_ACCOUNT, KubeReviewer, Verifier};

#[derive(Parser)]
#[command(name = "cluster-github-broker", version, about)]
struct Config {
    #[arg(long, env = "LISTEN", default_value = "0.0.0.0:9490")]
    listen: SocketAddr,
    /// The operator's bearer token (full access). Required with `--auth
    /// shared`; optional with `--auth k8s`. Never give it to worker pods.
    #[arg(long, env = "GITHUB_BROKER_TOKEN", hide_env_values = true)]
    token: Option<String>,
    /// How callers authenticate: `k8s` (worker pods by their projected
    /// ServiceAccount token, checked with TokenReview; the operator by
    /// GITHUB_BROKER_TOKEN) or `shared` (GITHUB_BROKER_TOKEN only).
    #[arg(long = "auth", env = "AUTH_MODE", default_value = "k8s")]
    auth_mode: AuthMode,
    /// Audience worker tokens must be bound to.
    #[arg(long, env = "TOKEN_AUDIENCE", default_value = "github-broker")]
    token_audience: String,
    /// The ServiceAccount worker pods run as.
    #[arg(long, env = "WORKER_SERVICE_ACCOUNT", default_value = DEFAULT_WORKER_SERVICE_ACCOUNT)]
    worker_service_account: String,
    /// The GitHub App's numeric id (its settings page, "App ID").
    #[arg(long, env = "GITHUB_APP_ID")]
    app_id: u64,
    /// The App's private key (PEM), as downloaded from its settings page.
    #[arg(long, env = "GITHUB_APP_PRIVATE_KEY_FILE")]
    private_key_file: PathBuf,
    /// More GitHub Apps, tried in order after the first for an owner it isn't
    /// installed on (an enterprise App can't go on a personal account):
    /// `<app id>=<private key file>`, comma-separated.
    #[arg(long, env = "GITHUB_EXTRA_APPS", value_delimiter = ',')]
    extra_apps: Vec<String>,
    /// The account or org used when a pod doesn't name one.
    #[arg(long, env = "GITHUB_DEFAULT_OWNER")]
    default_owner: Option<String>,
    /// Permissions of every minted token, as a JSON object
    /// (default: contents, pull_requests, issues write; metadata read).
    #[arg(long, env = "GITHUB_TOKEN_PERMISSIONS")]
    permissions: Option<String>,
    /// GitHub's API (GitHub Enterprise Server: https://<host>/api/v3).
    #[arg(long, env = "GITHUB_API_URL", default_value = "https://api.github.com")]
    api: String,
}

#[tokio::main]
async fn main() -> anyhow::Result<()> {
    // reqwest's and kube's rustls need one crypto provider picked when
    // several are built in.
    let _ = rustls::crypto::aws_lc_rs::default_provider().install_default();
    tracing_subscriber::fmt()
        .with_env_filter(
            tracing_subscriber::EnvFilter::try_from_default_env()
                .unwrap_or_else(|_| "info,kube=warn".into()),
        )
        .init();
    let cfg = Config::parse();
    let pem = std::fs::read(&cfg.private_key_file)?;
    let permissions = match &cfg.permissions {
        Some(p) => serde_json::from_str(p).context("GITHUB_TOKEN_PERMISSIONS is not JSON")?,
        None => default_permissions(),
    };
    let mut apps = vec![
        App::new(cfg.app_id, &pem, &cfg.api, cfg.default_owner.clone())?
            .with_permissions(permissions.clone())
            .context("GITHUB_TOKEN_PERMISSIONS")?,
    ];
    let mut extra_ids = Vec::new();
    for spec in cfg
        .extra_apps
        .iter()
        .map(|s| s.trim())
        .filter(|s| !s.is_empty())
    {
        let (id, file) = spec
            .split_once('=')
            .with_context(|| format!("GITHUB_EXTRA_APPS: {spec:?} is not <app id>=<key file>"))?;
        let id: u64 = id
            .trim()
            .parse()
            .with_context(|| format!("GITHUB_EXTRA_APPS: app id {id:?}"))?;
        let pem = std::fs::read(file.trim())
            .with_context(|| format!("GITHUB_EXTRA_APPS: key of app {id}"))?;
        apps.push(App::new(id, &pem, &cfg.api, None)?.with_permissions(permissions.clone())?);
        extra_ids.push(id);
    }
    let app = Apps::new(apps)?;
    let operator = cfg.token.clone().filter(|t| !t.is_empty());
    let auth = match cfg.auth_mode {
        AuthMode::K8s => {
            let client = kube::Client::try_default().await.context(
                "connecting to the Kubernetes API (for TokenReview; --auth shared runs without it)",
            )?;
            Verifier::k8s(
                operator,
                Arc::new(KubeReviewer(client)),
                &cfg.token_audience,
                &cfg.worker_service_account,
            )
        }
        AuthMode::Shared => match operator {
            Some(t) => Verifier::shared(t),
            None => bail!("--auth shared needs GITHUB_BROKER_TOKEN"),
        },
    };
    let state = Arc::new(AppState { app, auth });
    let listener = tokio::net::TcpListener::bind(cfg.listen).await?;
    tracing::info!(
        addr = %cfg.listen,
        app_id = cfg.app_id,
        extra_app_ids = ?extra_ids,
        default_owner = ?cfg.default_owner,
        auth = %cfg.auth_mode,
        audience = cfg.token_audience,
        "listening"
    );
    shutdown::serve(listener, router(state), shutdown::signal(), shutdown::DRAIN).await?;
    Ok(())
}
