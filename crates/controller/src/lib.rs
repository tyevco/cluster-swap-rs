//! cluster-swap-controller: the Claude account pool, leases, cluster-wide
//! cooldowns, the fallback guard and the single-writer OAuth refresh.
//!
//! - [`lease_manager`]: the placement rules, pure and unit-tested.
//! - [`state`]: shared state and the publish path (SSE wake-ups, annotations).
//! - [`k8s_store`]: Secret and pod watchers.
//! - [`refresher`]: the refresh tick and token adoption.
//! - [`usage`]: the usage poller behind the near-limit rule.
//! - [`server`]: the HTTP + SSE API.
//! - [`shutdown`]: SIGTERM / Ctrl-C and a bounded drain.

pub mod config;
pub mod k8s_store;
pub mod lease_manager;
pub mod refresher;
pub mod server;
pub mod shutdown;
pub mod state;
pub mod usage;
