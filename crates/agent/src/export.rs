//! `cswap export-k8s-secret`: turn the account Claude Code is logged in to on
//! this machine into an account Secret for the controller.
//!
//! The credential is read through `cswap_core::credentials::CredentialStore`
//! (the macOS Keychain included); the `oauthAccount` from the global config.
//! To export several claude-swap slots, `cswap switch` to each in turn and
//! export it.
//!
//! Once exported, the controller refreshes that account; a Claude Code still
//! using it on this machine would spend the same single-use refresh token. Log
//! this machine out of the account (or stop using it here) after exporting.

use std::io::Write;

use anyhow::{Context, Result, bail};
use base64::Engine;
use clap::Args;
use cluster_swap_proto::{self as proto, keys};
use cswap_core::Env;
use cswap_core::credentials::{BackupLayout, CredentialStore};
use cswap_core::paths::backup_root;

use crate::writer::Writer;

#[derive(Debug, Clone, Args)]
pub struct ExportArgs {
    /// Secret name (a DNS label).
    #[arg(long)]
    pub name: String,
    #[arg(long)]
    pub namespace: Option<String>,
    /// Slot name shown in status (defaults to the Secret name).
    #[arg(long)]
    pub slot_name: Option<String>,
    /// Lower is preferred.
    #[arg(long, default_value_t = 100)]
    pub priority: i32,
    /// Use this account only when every primary account is exhausted.
    #[arg(long)]
    pub fallback: bool,
    #[arg(long)]
    pub max_pods: Option<u32>,
    /// Owner slug: lease this account only to pods labelled
    /// `herdr.dev/owner-slug` with the same slug (a DNS label).
    #[arg(long, value_parser = parse_owner)]
    pub owner: Option<String>,
}

/// An owner slug must be a valid Kubernetes label value that is also a DNS
/// label: lowercase alphanumerics and `-`, at most 63, alphanumeric ends.
fn parse_owner(s: &str) -> Result<String, String> {
    let ok = !s.is_empty()
        && s.len() <= 63
        && s.bytes()
            .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'-')
        && !s.starts_with('-')
        && !s.ends_with('-');
    if ok {
        Ok(s.to_owned())
    } else {
        Err(format!("{s:?} is not a DNS label (a-z, 0-9, -)"))
    }
}

pub fn run(args: &ExportArgs) -> Result<()> {
    let env = Env::from_process();
    let store = CredentialStore::new(env.clone(), BackupLayout::under(&backup_root(&env)));
    let credentials = store
        .read_credentials()
        .filter(|c| !c.is_empty())
        .context("no Claude Code credential found on this machine")?;
    if !proto::is_usable_credential(&credentials) {
        bail!("the live credential is not an OAuth login (an API key cannot be leased)");
    }
    let oauth_account = Writer::new(env)
        .live_oauth_account()
        .context("no oauthAccount in Claude Code's global config")?;
    if proto::account_uuid(&oauth_account).is_none() {
        bail!("the live oauthAccount has no accountUuid");
    }
    let yaml = render(args, &credentials, &oauth_account);
    std::io::stdout().write_all(yaml.as_bytes())?;
    eprintln!(
        "note: the output holds live credentials. Once the controller manages this account, \
         stop using it in Claude Code on this machine: a local refresh would spend the token the cluster holds."
    );
    Ok(())
}

fn quote(s: &str) -> String {
    serde_json::to_string(s).unwrap_or_default()
}

pub fn render(args: &ExportArgs, credentials: &str, oauth_account: &str) -> String {
    let b64 = |s: &str| base64::engine::general_purpose::STANDARD.encode(s);
    let mut y = String::new();
    y.push_str("apiVersion: v1\nkind: Secret\nmetadata:\n");
    y.push_str(&format!("  name: {}\n", quote(&args.name)));
    if let Some(ns) = &args.namespace {
        y.push_str(&format!("  namespace: {}\n", quote(ns)));
    }
    y.push_str(&format!(
        "  labels:\n    {}: \"true\"\n",
        keys::ACCOUNT_LABEL
    ));
    if let Some(o) = &args.owner {
        y.push_str(&format!(
            "    {}: {}\n",
            keys::ACCOUNT_OWNER_LABEL,
            quote(o)
        ));
    }
    y.push_str("  annotations:\n");
    y.push_str(&format!(
        "    {}: {}\n",
        keys::SLOT_NAME,
        quote(args.slot_name.as_deref().unwrap_or(&args.name))
    ));
    y.push_str(&format!("    {}: \"{}\"\n", keys::PRIORITY, args.priority));
    y.push_str(&format!(
        "    {}: \"{}\"\n",
        keys::IS_FALLBACK,
        args.fallback
    ));
    if let Some(m) = args.max_pods {
        y.push_str(&format!("    {}: \"{}\"\n", keys::MAX_PODS, m));
    }
    y.push_str("type: Opaque\ndata:\n");
    y.push_str(&format!(
        "  {}: {}\n",
        keys::CREDENTIALS_KEY,
        b64(credentials)
    ));
    y.push_str(&format!(
        "  {}: {}\n",
        keys::OAUTH_ACCOUNT_KEY,
        b64(oauth_account)
    ));
    y
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn renders_a_secret() {
        let args = ExportArgs {
            name: "claude-account-1".into(),
            namespace: Some("herdr".into()),
            slot_name: None,
            priority: 10,
            fallback: true,
            max_pods: Some(2),
            owner: None,
        };
        let y = render(&args, "{}", r#"{"accountUuid":"u"}"#);
        assert!(!y.contains("owner-slug"));
        assert!(y.contains("name: \"claude-account-1\""));
        assert!(y.contains("cluster-swap.dev/account: \"true\""));
        assert!(y.contains("cluster-swap.dev/slot-name: \"claude-account-1\""));
        assert!(y.contains("cluster-swap.dev/is-fallback: \"true\""));
        assert!(y.contains("cluster-swap.dev/max-pods: \"2\""));
        assert!(y.contains("credentials.json: e30=\n"));

        let owned = ExportArgs {
            owner: Some("alice".into()),
            ..args
        };
        let y = render(&owned, "{}", r#"{"accountUuid":"u"}"#);
        assert!(
            y.contains("  labels:\n    cluster-swap.dev/account: \"true\"\n    cluster-swap.dev/owner-slug: \"alice\"\n"),
            "{y}"
        );
    }

    #[test]
    fn owner_must_be_a_dns_label() {
        assert!(parse_owner("alice-2").is_ok());
        for bad in ["", "Alice", "-a", "a-", "a.b", "a_b", &"a".repeat(64)] {
            assert!(parse_owner(bad).is_err(), "{bad:?}");
        }
    }
}
