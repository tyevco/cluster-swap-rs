//! Wire types shared by `cluster-swap-controller` and `cswap-agent`, and the
//! Kubernetes label and annotation keys that form the contract with other
//! tools (herdr-cluster reads the pod annotations).
//!
//! Nothing here carries behaviour beyond parsing: the lease rules live in the
//! controller, the file writes in the agent.

pub mod api;
pub mod keys;
pub mod model;

pub use api::*;
pub use model::*;
