//! Label, annotation and Secret data keys.

/// Label selecting the Secrets that hold one Claude account each.
pub const ACCOUNT_LABEL: &str = "cluster-swap.dev/account";

/// Label on an account Secret: the owner slug whose pods alone may lease it.
/// Absent: the shared pool of unowned pods.
pub const ACCOUNT_OWNER_LABEL: &str = "cluster-swap.dev/owner-slug";

/// Default label on a worker pod naming its owner slug (the controller's
/// `--pod-owner-label`).
pub const POD_OWNER_LABEL: &str = "herdr.dev/owner-slug";
/// Pod label: the lane 2 pool the pod belongs to; its owner is then
/// `pool.<pool>` (`POOL_OWNER_PREFIX`).
pub const POD_POOL_LABEL: &str = "herdr.dev/pool";
/// A pool's owner slug: this, then the pool name. People's slugs have no `.`.
pub const POOL_OWNER_PREFIX: &str = "pool.";

/// Secret annotations (set by people, except `COOLDOWN_UNTIL` and
/// `LAST_ERROR`, which the controller writes).
pub const SLOT_NAME: &str = "cluster-swap.dev/slot-name";
pub const PRIORITY: &str = "cluster-swap.dev/priority";
pub const IS_FALLBACK: &str = "cluster-swap.dev/is-fallback";
pub const MAX_PODS: &str = "cluster-swap.dev/max-pods";
pub const COOLDOWN_UNTIL: &str = "cluster-swap.dev/cooldown-until";
pub const LAST_ERROR: &str = "cluster-swap.dev/last-error";

/// Secret data keys.
pub const CREDENTIALS_KEY: &str = "credentials.json";
pub const OAUTH_ACCOUNT_KEY: &str = "oauth_account.json";

/// Pod annotations the controller writes; the integration contract with
/// schedulers such as herdr-cluster.
pub const ACTIVE_ACCOUNT: &str = "cluster-swap.dev/active-account";
pub const ACCOUNT_HEALTHY: &str = "cluster-swap.dev/account-healthy";

/// Default controller port.
pub const DEFAULT_PORT: u16 = 9488;
