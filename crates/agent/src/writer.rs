//! Write a leased account into Claude Code's files without ever showing a
//! running Claude Code a torn or mismatched state.
//!
//! - **Paths** are Claude Code's own resolution (`cswap_core::paths`):
//!   `CLAUDE_CONFIG_DIR`, `CLAUDE_SECURESTORAGE_CONFIG_DIR` and the
//!   `.config.json` rule included, so the files written are the files read.
//! - **Locks** are Claude Code's own `proper-lockfile` directory locks
//!   (`cswap_core::claude_locks`): the credential pair, then the config lock,
//!   both held across both writes, the order claude-swap's switch uses. Under
//!   them a concurrent Claude Code refresh is serialised against the swap and
//!   its double-checked re-read sees the new credential instead of
//!   overwriting it with the old account's.
//! - **Writes** are temp + fsync + rename (`cswap_core::fsutil`), 0600.
//! - **Config**: only the top-level `oauthAccount` key of the global config is
//!   replaced; every other key is kept. An unreadable config is never
//!   overwritten.
//! - **Shared credential fields** (MCP OAuth, plugin secrets) belong to the
//!   machine, not the account; they are carried over from the current file.
//! - A file already holding the target content is not rewritten.

use std::path::PathBuf;

use anyhow::{Context, Result, bail};
use cluster_swap_proto as proto;
use cswap_core::claude_locks::{self, claude_config_lock, claude_credentials_lock};
use cswap_core::credentials::{merge_shared_credential_fields, shared_credential_fields};
use cswap_core::fsutil::{WriteOptions, atomic_write_text, read_text_with_retry};
use cswap_core::paths::{credentials_path, global_config_path};
use cswap_core::{Env, pyjson};
use serde_json::{Map, Value};

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Written {
    pub credentials: bool,
    pub config: bool,
}

pub struct Writer {
    env: Env,
}

impl Writer {
    pub fn new(env: Env) -> Self {
        Writer { env }
    }

    pub fn from_process() -> Self {
        Writer::new(Env::from_process())
    }

    pub fn credentials_path(&self) -> PathBuf {
        credentials_path(&self.env)
    }

    pub fn config_path(&self) -> PathBuf {
        global_config_path(&self.env)
    }

    /// Install a lease's credential and `oauthAccount`.
    pub fn apply(&self, credentials_json: &str, oauth_account_json: &str) -> Result<Written> {
        if !proto::is_usable_credential(credentials_json) {
            bail!("refusing to write a credential without claudeAiOauth.accessToken");
        }
        if proto::account_uuid(oauth_account_json).is_none() {
            bail!("refusing to write an oauthAccount without accountUuid");
        }
        let Value::Object(oauth_account) = serde_json::from_str(oauth_account_json)? else {
            bail!("oauthAccount is not a JSON object");
        };

        let _credentials_lock = claude_credentials_lock(&self.env, claude_locks::DEFAULT_TIMEOUT)?;
        let _config_lock = claude_config_lock(&self.env, claude_locks::DEFAULT_TIMEOUT)?;

        let cred_path = self.credentials_path();
        let current = read_optional(&cred_path)?;
        let target = match current
            .as_deref()
            .and_then(|c| shared_credential_fields(Some(c)))
        {
            Some(shared) if !shared.is_empty() => {
                merge_shared_credential_fields(credentials_json, &shared)
            }
            _ => credentials_json.to_owned(),
        };
        let credentials = if current.as_deref() != Some(target.as_str()) {
            self.write(&cred_path, &target)?;
            true
        } else {
            false
        };

        let config_path = self.config_path();
        let mut config = match read_optional(&config_path)? {
            Some(text) => match serde_json::from_str::<Value>(&text) {
                Ok(Value::Object(m)) => m,
                _ => bail!(
                    "{} is not a JSON object; refusing to overwrite it",
                    config_path.display()
                ),
            },
            None => Map::new(),
        };
        let new_section = Value::Object(oauth_account);
        let config_changed = config.get("oauthAccount") != Some(&new_section);
        if config_changed {
            config.insert("oauthAccount".into(), new_section);
            self.write(&config_path, &pyjson::dumps_indent2(&Value::Object(config)))?;
        }
        Ok(Written {
            credentials,
            config: config_changed,
        })
    }

    /// Remove a withdrawn lease: drop `claudeAiOauth` from the credential
    /// file (keeping machine-shared fields such as MCP OAuth; the file goes
    /// when nothing else is left, or when it is not a JSON object) and the
    /// `oauthAccount` key from the global config, under the same locks as
    /// [`Self::apply`]. An unreadable config is left alone.
    pub fn revoke(&self) -> Result<Written> {
        let _credentials_lock = claude_credentials_lock(&self.env, claude_locks::DEFAULT_TIMEOUT)?;
        let _config_lock = claude_config_lock(&self.env, claude_locks::DEFAULT_TIMEOUT)?;

        let cred_path = self.credentials_path();
        let credentials = match read_optional(&cred_path)? {
            None => false,
            Some(text) => match serde_json::from_str::<Value>(&text) {
                Ok(Value::Object(mut m)) => {
                    if m.remove("claudeAiOauth").is_none() {
                        false
                    } else if m.is_empty() {
                        remove_file(&cred_path)?;
                        true
                    } else {
                        self.write(&cred_path, &pyjson::dumps_indent2(&Value::Object(m)))?;
                        true
                    }
                }
                _ => {
                    remove_file(&cred_path)?;
                    true
                }
            },
        };

        let config_path = self.config_path();
        let config = match read_optional(&config_path)? {
            Some(text) => match serde_json::from_str::<Value>(&text) {
                Ok(Value::Object(mut m)) if m.contains_key("oauthAccount") => {
                    m.remove("oauthAccount");
                    self.write(&config_path, &pyjson::dumps_indent2(&Value::Object(m)))?;
                    true
                }
                _ => false,
            },
            None => false,
        };
        Ok(Written {
            credentials,
            config,
        })
    }

    fn write(&self, path: &std::path::Path, text: &str) -> Result<()> {
        if let Some(parent) = path.parent() {
            self.env.check_write(parent)?;
            std::fs::create_dir_all(parent)
                .with_context(|| format!("creating {}", parent.display()))?;
        }
        atomic_write_text(&self.env, path, text, WriteOptions::default())
            .with_context(|| format!("writing {}", path.display()))
    }

    /// The live credential file's content, if any.
    pub fn read_credentials(&self) -> Result<Option<String>> {
        read_optional(&self.credentials_path())
    }

    /// `accountUuid` of the live `oauthAccount`.
    pub fn live_account_uuid(&self) -> Option<String> {
        let text = read_optional(&self.config_path()).ok()??;
        let v: Value = serde_json::from_str(&text).ok()?;
        proto::account_uuid(&v.get("oauthAccount")?.to_string())
    }

    /// The live `oauthAccount` object as JSON text.
    pub fn live_oauth_account(&self) -> Option<String> {
        let text = read_optional(&self.config_path()).ok()??;
        let v: Value = serde_json::from_str(&text).ok()?;
        Some(v.get("oauthAccount")?.to_string())
    }
}

fn remove_file(path: &std::path::Path) -> Result<()> {
    match std::fs::remove_file(path) {
        Ok(()) => Ok(()),
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(()),
        Err(e) => Err(e).with_context(|| format!("removing {}", path.display())),
    }
}

fn read_optional(path: &std::path::Path) -> Result<Option<String>> {
    match read_text_with_retry(path) {
        Ok(t) => Ok(Some(t)),
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(None),
        Err(e) => Err(e).with_context(|| format!("reading {}", path.display())),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use cswap_core::Platform;

    const CREDS: &str =
        r#"{"claudeAiOauth":{"accessToken":"a1","refreshToken":"r1","expiresAt":1800000000000}}"#;
    const ACCT: &str = r#"{"accountUuid":"u-1","emailAddress":"one@example.com"}"#;

    fn sandbox() -> (tempfile::TempDir, Writer) {
        let dir = tempfile::tempdir().unwrap();
        let home = dir.path().join("home");
        std::fs::create_dir_all(&home).unwrap();
        let env = Env::sandbox(dir.path(), Platform::Linux);
        (dir, Writer::new(env))
    }

    #[test]
    fn writes_both_files_and_preserves_other_config_keys() {
        let (_d, w) = sandbox();
        let cfg = w.config_path();
        std::fs::create_dir_all(cfg.parent().unwrap()).unwrap();
        std::fs::write(
            &cfg,
            r#"{"numStartups": 7, "projects": {"/x": {}}, "oauthAccount": {"accountUuid": "old"}}"#,
        )
        .unwrap();

        let r = w.apply(CREDS, ACCT).unwrap();
        assert_eq!(
            r,
            Written {
                credentials: true,
                config: true
            }
        );
        assert_eq!(
            std::fs::read_to_string(w.credentials_path()).unwrap(),
            CREDS
        );
        let v: Value = serde_json::from_str(&std::fs::read_to_string(&cfg).unwrap()).unwrap();
        assert_eq!(v["numStartups"], 7);
        assert!(v["projects"]["/x"].is_object());
        assert_eq!(v["oauthAccount"]["accountUuid"], "u-1");
        assert_eq!(w.live_account_uuid().as_deref(), Some("u-1"));

        // Idempotent: nothing rewritten the second time.
        assert_eq!(
            w.apply(CREDS, ACCT).unwrap(),
            Written {
                credentials: false,
                config: false
            }
        );
        // Locks released.
        assert!(!claude_locks::config_lock_dir(&w.env).exists());
    }

    #[cfg(unix)]
    #[test]
    fn credential_file_is_private() {
        use std::os::unix::fs::PermissionsExt;
        let (_d, w) = sandbox();
        w.apply(CREDS, ACCT).unwrap();
        let mode = std::fs::metadata(w.credentials_path())
            .unwrap()
            .permissions()
            .mode();
        assert_eq!(mode & 0o777, 0o600);
    }

    #[test]
    fn keeps_machine_shared_credential_fields() {
        let (_d, w) = sandbox();
        let p = w.credentials_path();
        std::fs::create_dir_all(p.parent().unwrap()).unwrap();
        std::fs::write(
            &p,
            r#"{"claudeAiOauth":{"accessToken":"old"},"mcpOAuth":{"srv":"tok"}}"#,
        )
        .unwrap();
        w.apply(CREDS, ACCT).unwrap();
        let v: Value = serde_json::from_str(&std::fs::read_to_string(&p).unwrap()).unwrap();
        assert_eq!(v["claudeAiOauth"]["accessToken"], "a1");
        assert_eq!(v["mcpOAuth"]["srv"], "tok");
    }

    #[test]
    fn refuses_bad_input_and_unreadable_config() {
        let (_d, w) = sandbox();
        assert!(w.apply("{}", ACCT).is_err());
        assert!(w.apply(CREDS, r#"{"accountUuid":""}"#).is_err());
        assert!(!w.credentials_path().exists());

        let cfg = w.config_path();
        std::fs::create_dir_all(cfg.parent().unwrap()).unwrap();
        std::fs::write(&cfg, "{not json").unwrap();
        assert!(w.apply(CREDS, ACCT).is_err());
        assert_eq!(std::fs::read_to_string(&cfg).unwrap(), "{not json");
    }

    #[test]
    fn revoke_removes_the_lease_and_keeps_the_rest() {
        let (_d, w) = sandbox();
        let p = w.credentials_path();
        std::fs::create_dir_all(p.parent().unwrap()).unwrap();
        std::fs::write(
            &p,
            r#"{"claudeAiOauth":{"accessToken":"old"},"mcpOAuth":{"srv":"tok"}}"#,
        )
        .unwrap();
        let cfg = w.config_path();
        std::fs::create_dir_all(cfg.parent().unwrap()).unwrap();
        std::fs::write(
            &cfg,
            r#"{"numStartups": 7, "oauthAccount": {"accountUuid": "u-1"}}"#,
        )
        .unwrap();

        assert_eq!(
            w.revoke().unwrap(),
            Written {
                credentials: true,
                config: true
            }
        );
        let v: Value = serde_json::from_str(&std::fs::read_to_string(&p).unwrap()).unwrap();
        assert!(v.get("claudeAiOauth").is_none());
        assert_eq!(v["mcpOAuth"]["srv"], "tok");
        let c: Value = serde_json::from_str(&std::fs::read_to_string(&cfg).unwrap()).unwrap();
        assert!(c.get("oauthAccount").is_none());
        assert_eq!(c["numStartups"], 7);
        assert_eq!(w.live_account_uuid(), None);
        // Idempotent.
        assert_eq!(
            w.revoke().unwrap(),
            Written {
                credentials: false,
                config: false
            }
        );
        assert!(!claude_locks::config_lock_dir(&w.env).exists());

        // A file holding only the lease goes entirely.
        std::fs::remove_file(&p).unwrap();
        w.apply(CREDS, ACCT).unwrap();
        w.revoke().unwrap();
        assert!(!p.exists());
    }

    #[test]
    fn honours_claude_config_dir() {
        let dir = tempfile::tempdir().unwrap();
        let profile = dir.path().join("profile");
        let env = Env::sandbox(dir.path(), Platform::Linux)
            .with_var("CLAUDE_CONFIG_DIR", profile.as_os_str());
        let w = Writer::new(env);
        w.apply(CREDS, ACCT).unwrap();
        assert!(profile.join(".credentials.json").exists());
        assert!(w.config_path().starts_with(&profile));
    }
}
