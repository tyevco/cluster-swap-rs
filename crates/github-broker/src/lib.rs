//! `cluster-github-broker`: gives agent pods short-lived GitHub App
//! installation tokens. The App's private key lives only here; pods ask for
//! an hour-long token for one repository (or the account a repo belongs
//! to), with a fixed permission set, and for the bot's git identity. Pods
//! authenticate with their projected ServiceAccount token.
//!
//! Any GitHub App works: configure its id and private key (and optionally a
//! default owner), and install it on the accounts or orgs whose repos the
//! agents may touch.

pub mod github;
pub mod server;
pub mod shutdown;
