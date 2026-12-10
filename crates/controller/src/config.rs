//! Controller configuration: flags, each also readable from the environment.

use std::net::SocketAddr;

use clap::Parser;
use cluster_k8s_auth::{AuthMode, DEFAULT_WORKER_SERVICE_ACCOUNT};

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

    /// Pod label naming the pod's owner slug. A pod carrying it is leased
    /// only accounts whose Secret carries the same
    /// `cluster-swap.dev/owner-slug` label.
    #[arg(long, env = "POD_OWNER_LABEL", default_value = cluster_swap_proto::keys::POD_OWNER_LABEL)]
    pub pod_owner_label: String,

    /// Pod label naming the lane 2 pool a pod belongs to (herdr-deploy's
    /// `herdr.dev/pool`). A pool pod's owner is `pool.<pool>` (a `.` no
    /// person's slug has), whatever its owner label says: it is leased only
    /// accounts whose Secret carries `cluster-swap.dev/owner-slug:
    /// pool.<pool>`, and those go to no other pod. Empty: pools are not
    /// told apart (their pods must then be kept out by --pod-selector).
    #[arg(long, env = "POD_POOL_LABEL", default_value = cluster_swap_proto::keys::POD_POOL_LABEL)]
    pub pod_pool_label: String,

    /// Lease nothing to pods without an owner label (every pod must belong
    /// to an owner).
    #[arg(long, env = "CSWAP_REQUIRE_OWNER")]
    pub require_owner: bool,

    #[arg(long, env = "LISTEN", default_value = "0.0.0.0:9488")]
    pub listen: SocketAddr,

    /// The operator's bearer token: full access (every pod, the full
    /// status). Never give it to a worker pod. Required with `--auth shared`
    /// unless --insecure-no-auth; optional with `--auth k8s`.
    #[arg(long, env = "CLUSTER_SWAP_TOKEN", hide_env_values = true)]
    pub token: Option<String>,

    /// How callers authenticate: `k8s` (worker pods by their projected
    /// ServiceAccount token, checked with TokenReview; the operator by
    /// CLUSTER_SWAP_TOKEN) or `shared` (CLUSTER_SWAP_TOKEN only, every holder
    /// is the operator).
    #[arg(long = "auth", env = "AUTH_MODE", default_value = "k8s")]
    pub auth_mode: AuthMode,

    /// Audience worker tokens must be bound to.
    #[arg(long, env = "TOKEN_AUDIENCE", default_value = "cluster-swap")]
    pub token_audience: String,

    /// The ServiceAccounts worker pods run as: a comma-separated list of
    /// `ns:name` (or the full `system:serviceaccount:ns:name`), a trailing
    /// `*` matching a name prefix (`herdr:herdr-worker,herdr:herdr-pool-*`;
    /// cluster_k8s_auth::WorkerAccounts).
    #[arg(long, env = "WORKER_SERVICE_ACCOUNT", default_value = DEFAULT_WORKER_SERVICE_ACCOUNT)]
    pub worker_service_account: String,

    /// Serve without authentication (local testing only).
    #[arg(long, env = "INSECURE_NO_AUTH")]
    pub insecure_no_auth: bool,

    /// `max-pods` for a Secret that does not set it. 1 keeps one Claude Code
    /// per account.
    #[arg(long, env = "DEFAULT_MAX_PODS", default_value_t = 1)]
    pub default_max_pods: u32,

    /// Cooldown when a rate-limit report carries no reset time.
    #[arg(long, env = "DEFAULT_COOLDOWN_SECS", default_value_t = 3600)]
    pub default_cooldown_secs: i64,

    /// Longest cooldown a rate-limit report can set (a report's `reset_at`
    /// is clamped to it). Claude's usage windows reset within 5 hours.
    #[arg(long, env = "MAX_COOLDOWN_SECS", default_value_t = 18000)]
    pub max_cooldown_secs: i64,

    /// A worker pod's rate-limit reports: at least this long apart. A report
    /// inside the interval only moves the pod, cooling nothing.
    #[arg(long, env = "RATE_LIMIT_REPORT_INTERVAL_SECS", default_value_t = 300)]
    pub rate_limit_report_interval_secs: i64,

    /// A worker pod's rate-limit reports that cool an account, per hour.
    #[arg(long, env = "RATE_LIMIT_REPORTS_PER_HOUR", default_value_t = 3)]
    pub rate_limit_reports_per_hour: u32,

    /// Moves a worker pod may ask for itself (`cswap next`, `cswap use`, and
    /// reports past their limit), per hour. Each move hands the pod another
    /// account's credential.
    #[arg(long, env = "POD_MOVES_PER_HOUR", default_value_t = 12)]
    pub pod_moves_per_hour: u32,

    /// Refresh an access token this long before it expires. Claude Code
    /// refreshes on its own inside its 5-minute buffer
    /// (`cswap_core::oauth::OAUTH_EXPIRY_BUFFER_MS`); refreshing well before
    /// that keeps the controller the only refresher.
    #[arg(long, env = "REFRESH_AHEAD_SECS", default_value_t = 1800)]
    pub refresh_ahead_secs: i64,

    /// Reconcile and refresh-check interval.
    #[arg(long, env = "TICK_SECS", default_value_t = 30)]
    pub tick_secs: u64,

    /// How often every account's usage is read (0: never, so no proactive
    /// moves). One read per account per pass, one account at a time.
    #[arg(long, env = "USAGE_POLL_SECS", default_value_t = 300)]
    pub usage_poll_secs: u64,

    /// An account at or over this percent of its 5-hour window is near its
    /// limit: picked last, pods moved off it (0: ignore this window).
    #[arg(long, env = "NEAR_LIMIT_FIVE_HOUR_PCT", default_value_t = 90)]
    pub near_limit_five_hour_pct: u8,

    /// The same for the weekly window.
    #[arg(long, env = "NEAR_LIMIT_SEVEN_DAY_PCT", default_value_t = 95)]
    pub near_limit_seven_day_pct: u8,

    /// Wait after a transient refresh failure before trying that account again.
    #[arg(long, env = "REFRESH_RETRY_SECS", default_value_t = 60)]
    pub refresh_retry_secs: i64,
}

impl Config {
    pub fn for_tests() -> Self {
        Config::parse_from([
            "test",
            "--insecure-no-auth",
            "--auth",
            "shared",
            "--namespace",
            "test",
        ])
    }
}
