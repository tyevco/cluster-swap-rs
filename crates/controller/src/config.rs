//! Controller configuration: flags, each also readable from the environment.

use std::net::SocketAddr;

use clap::Parser;

#[derive(Debug, Clone, Parser)]
#[command(name = "cluster-swap-controller", version, about)]
pub struct Config {
    /// Namespace holding the account Secrets and worker pods. Defaults to the
    /// service account's namespace.
    #[arg(long, env = "NAMESPACE")]
    pub namespace: Option<String>,

    /// Label selector for the worker pods that receive leases.
    #[arg(long, env = "POD_SELECTOR", default_value = "app=herdr-worker")]
    pub pod_selector: String,

    /// Label selector for account Secrets.
    #[arg(
        long,
        env = "ACCOUNT_SELECTOR",
        default_value = "cluster-swap.dev/account=true"
    )]
    pub account_selector: String,

    #[arg(long, env = "LISTEN", default_value = "0.0.0.0:9488")]
    pub listen: SocketAddr,

    /// Bearer token agents and the CLI must present. Required unless
    /// --insecure-no-auth: the stream hands out live credentials.
    #[arg(long, env = "CLUSTER_SWAP_TOKEN", hide_env_values = true)]
    pub token: Option<String>,

    /// Serve without authentication (local testing only).
    #[arg(long, env = "INSECURE_NO_AUTH")]
    pub insecure_no_auth: bool,

    /// `max-pods` for a Secret that does not set it. 1 keeps one Claude Code
    /// per account, the only arrangement in which no pod can spend another's
    /// refresh token.
    #[arg(long, env = "DEFAULT_MAX_PODS", default_value_t = 1)]
    pub default_max_pods: u32,

    /// Cooldown when a rate-limit report carries no reset time.
    #[arg(long, env = "DEFAULT_COOLDOWN_SECS", default_value_t = 3600)]
    pub default_cooldown_secs: i64,

    /// Refresh an access token this long before it expires. Claude Code
    /// refreshes on its own inside its 5-minute buffer
    /// (`cswap_core::oauth::OAUTH_EXPIRY_BUFFER_MS`); refreshing well before
    /// that keeps the controller the only refresher.
    #[arg(long, env = "REFRESH_AHEAD_SECS", default_value_t = 1800)]
    pub refresh_ahead_secs: i64,

    /// Reconcile and refresh-check interval.
    #[arg(long, env = "TICK_SECS", default_value_t = 30)]
    pub tick_secs: u64,

    /// Wait after a transient refresh failure before trying that account again.
    #[arg(long, env = "REFRESH_RETRY_SECS", default_value_t = 60)]
    pub refresh_retry_secs: i64,
}

impl Config {
    pub fn for_tests() -> Self {
        Config::parse_from(["test", "--insecure-no-auth", "--namespace", "test"])
    }
}
