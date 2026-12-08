//! The GitHub App side: app JWTs, installations, installation tokens, and
//! the App's bot identity.
//!
//! An installation token is good for an hour. Tokens are cached per
//! (installation, repository scope) and minted again 10 minutes before they
//! expire. Every token is minted with a fixed permission set (by default
//! contents, pull requests and issues write, metadata read: no workflows, no
//! administration); a request naming a repository also restricts the token to
//! that one repository.
//!
//! Locks are never held across a request to GitHub except a per-key one, so
//! many pods asking for the same token at once cause one mint, and a slow
//! GitHub blocks nobody else. An owner the App is not installed on is
//! remembered for a minute, and installations are listed again at most once
//! a minute, so unknown owners cannot turn into a stream of GitHub calls.

use std::collections::HashMap;
use std::sync::{Arc, Mutex as StdMutex};
use std::time::{Duration, Instant};

use chrono::{DateTime, Utc};
use jsonwebtoken::{Algorithm, EncodingKey, Header};
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use tokio::sync::Mutex;

/// Minted again when less than this is left.
const REFRESH_BEFORE: Duration = Duration::from_secs(600);
/// Installations are listed again at most this often (on a miss).
pub const RELIST_EVERY: Duration = Duration::from_secs(60);
/// Most tokens and remembered misses kept.
const CACHE_CAP: usize = 1024;

/// The default permission set of a minted token.
pub fn default_permissions() -> Value {
    json!({
        "contents": "write",
        "pull_requests": "write",
        "metadata": "read",
        "issues": "write",
    })
}

#[derive(Debug, thiserror::Error)]
pub enum BrokerError {
    #[error("the GitHub App is not installed on {0}; install it there first")]
    NotInstalled(String),
    #[error("the GitHub App's installation on {0} cannot reach repository {1}")]
    RepoNotAccessible(String, String),
    #[error("the App is installed on several accounts ({0}); ask for one with ?owner= or ?repo=")]
    Ambiguous(String),
    #[error("the GitHub App is not installed anywhere yet")]
    NoInstallations,
    #[error("{0}")]
    BadRequest(String),
    #[error("GitHub: {0}")]
    Upstream(String),
    #[error(
        "the GitHub App's installation on {0} has none of the permissions tokens are minted with"
    )]
    NoPermissions(String),
}

impl From<reqwest::Error> for BrokerError {
    fn from(e: reqwest::Error) -> Self {
        Self::Upstream(e.to_string())
    }
}

/// A token for one installation, as handed to a pod.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Token {
    pub token: String,
    pub expires_at: DateTime<Utc>,
    /// The account the installation belongs to, as GitHub spells it.
    pub owner: String,
    /// The one repository the token is limited to, when one was asked for.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub repository: Option<String>,
}

/// Who commits made with the App's tokens should be by.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Identity {
    pub slug: String,
    /// `<slug>[bot]`
    pub name: String,
    /// `<bot user id>+<slug>[bot]@users.noreply.github.com`, which GitHub
    /// links to the bot.
    pub email: String,
}

/// A GitHub account login: letters, digits and hyphens.
pub fn valid_owner(owner: &str) -> bool {
    !owner.is_empty()
        && owner.len() <= 39
        && owner
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b == b'-')
}

/// A repository name: letters, digits, `.`, `_` and `-`.
pub fn valid_repo_name(name: &str) -> bool {
    !name.is_empty()
        && name.len() <= 100
        && name != "."
        && name != ".."
        && name
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'_' | b'-'))
}

/// What a pod asks for: an owner (else the default, else the only
/// installation), optionally narrowed to one repository.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Want {
    pub owner: Option<String>,
    pub repo: Option<String>,
}

impl Want {
    /// From the `owner` and `repo` (`owner/name`) query parameters.
    pub fn parse(owner: Option<&str>, repo: Option<&str>) -> Result<Want, BrokerError> {
        let owner = owner.map(str::trim).filter(|o| !o.is_empty());
        if let Some(o) = owner
            && !valid_owner(o)
        {
            return Err(BrokerError::BadRequest(format!("invalid owner {o:?}")));
        }
        let Some(repo) = repo.map(str::trim).filter(|r| !r.is_empty()) else {
            return Ok(Want {
                owner: owner.map(str::to_owned),
                repo: None,
            });
        };
        let (ro, name) = repo.split_once('/').ok_or_else(|| {
            BrokerError::BadRequest(format!("repo must be owner/name, got {repo:?}"))
        })?;
        if !valid_owner(ro) || !valid_repo_name(name) {
            return Err(BrokerError::BadRequest(format!("invalid repo {repo:?}")));
        }
        if let Some(o) = owner
            && !o.eq_ignore_ascii_case(ro)
        {
            return Err(BrokerError::BadRequest(format!(
                "owner {o:?} does not match repo {repo:?}"
            )));
        }
        Ok(Want {
            owner: Some(ro.to_owned()),
            repo: Some(name.to_owned()),
        })
    }
}

/// Several GitHub Apps, for owners one App can't be installed on (an
/// enterprise-owned App can't go on a personal account). A token comes from
/// the first App, in order, installed on the owner with the repository; a
/// request naming no owner goes to the first (its `default_owner`).
pub struct Apps(Vec<App>);

impl Apps {
    /// `apps` in order of preference; never empty.
    pub fn new(apps: Vec<App>) -> anyhow::Result<Self> {
        anyhow::ensure!(!apps.is_empty(), "at least one GitHub App");
        Ok(Self(apps))
    }

    pub async fn token(&self, want: &Want) -> Result<Token, BrokerError> {
        if want.owner.is_none() {
            return self.0[0].token(want).await;
        }
        let mut first = None;
        for app in &self.0 {
            match app.token(want).await {
                Ok(t) => return Ok(t),
                // Not this App's: the next may have it.
                Err(
                    e @ (BrokerError::NotInstalled(_)
                    | BrokerError::NoInstallations
                    | BrokerError::RepoNotAccessible(..)),
                ) => {
                    first.get_or_insert(e);
                }
                Err(e) => return Err(e),
            }
        }
        Err(first.expect("Apps is never empty"))
    }

    /// The first App's bot: the identity commits are made as.
    pub async fn identity(&self) -> Result<Identity, BrokerError> {
        self.0[0].identity().await
    }
}

impl From<App> for Apps {
    fn from(app: App) -> Self {
        Self(vec![app])
    }
}

pub struct App {
    id: u64,
    key: EncodingKey,
    api: String,
    default_owner: Option<String>,
    permissions: Value,
    http: reqwest::Client,
    state: StdMutex<State>,
    /// One listing of installations at a time.
    listing: Mutex<()>,
    identity: Mutex<Option<Identity>>,
}

/// (installation id, lowercased repository name or none)
type Key = (u64, Option<String>);

#[derive(Default)]
struct State {
    /// lowercased account login -> (installation id, login as GitHub spells it)
    installations: HashMap<String, (u64, String)>,
    /// installation id -> the permissions it was granted (from the listing)
    granted: HashMap<u64, Value>,
    /// When installations were last listed (or tried).
    listed_at: Option<Instant>,
    /// Owners found not installed, by lowercased login.
    misses: HashMap<String, Instant>,
    tokens: HashMap<Key, Token>,
    /// One mint per key at a time.
    minting: HashMap<Key, Arc<Mutex<()>>>,
}

#[derive(Serialize)]
struct Claims {
    iat: i64,
    exp: i64,
    iss: String,
}

#[derive(Deserialize)]
struct Installation {
    id: u64,
    account: Account,
    #[serde(default)]
    permissions: Option<Value>,
}

#[derive(Deserialize)]
struct Account {
    login: String,
}

#[derive(Deserialize)]
struct AccessToken {
    token: String,
    expires_at: DateTime<Utc>,
}

impl App {
    pub fn new(
        id: u64,
        private_key_pem: &[u8],
        api: &str,
        default_owner: Option<String>,
    ) -> anyhow::Result<Self> {
        Ok(Self {
            id,
            key: EncodingKey::from_rsa_pem(private_key_pem)?,
            api: api.trim_end_matches('/').to_owned(),
            default_owner: default_owner.filter(|o| !o.is_empty()),
            permissions: default_permissions(),
            http: reqwest::Client::builder()
                .user_agent("cluster-github-broker")
                .timeout(Duration::from_secs(20))
                .build()?,
            state: StdMutex::new(State::default()),
            listing: Mutex::new(()),
            identity: Mutex::new(None),
        })
    }

    /// Mint tokens with this permission set (a JSON object of GitHub App
    /// permission names to `read` / `write`) instead of the default.
    pub fn with_permissions(mut self, permissions: Value) -> anyhow::Result<Self> {
        let Value::Object(m) = &permissions else {
            anyhow::bail!("permissions must be a JSON object");
        };
        if m.is_empty() || !m.values().all(|v| v == "read" || v == "write") {
            anyhow::bail!("permissions must map names to \"read\" or \"write\"");
        }
        self.permissions = permissions;
        Ok(self)
    }

    fn lock(&self) -> std::sync::MutexGuard<'_, State> {
        self.state.lock().unwrap_or_else(|e| e.into_inner())
    }

    /// A JWT that authenticates as the App itself (10 minutes, backdated a
    /// minute for clock drift, as GitHub recommends).
    fn jwt(&self) -> Result<String, BrokerError> {
        let now = Utc::now().timestamp();
        let claims = Claims {
            iat: now - 60,
            exp: now + 540,
            iss: self.id.to_string(),
        };
        jsonwebtoken::encode(&Header::new(Algorithm::RS256), &claims, &self.key)
            .map_err(|e| BrokerError::Upstream(format!("signing the app JWT: {e}")))
    }

    async fn send(&self, req: reqwest::RequestBuilder) -> Result<reqwest::Response, BrokerError> {
        Ok(req
            .bearer_auth(self.jwt()?)
            .header("Accept", "application/vnd.github+json")
            .header("X-GitHub-Api-Version", "2022-11-28")
            .send()
            .await?)
    }

    async fn decode<T: for<'de> Deserialize<'de>>(
        resp: reqwest::Response,
    ) -> Result<T, BrokerError> {
        let status = resp.status();
        if !status.is_success() {
            let body = resp.text().await.unwrap_or_default();
            return Err(BrokerError::Upstream(format!(
                "{status}: {}",
                body.chars().take(300).collect::<String>()
            )));
        }
        Ok(resp.json().await?)
    }

    async fn call<T: for<'de> Deserialize<'de>>(
        &self,
        req: reqwest::RequestBuilder,
    ) -> Result<T, BrokerError> {
        Self::decode(self.send(req).await?).await
    }

    pub async fn identity(&self) -> Result<Identity, BrokerError> {
        let mut cached = self.identity.lock().await;
        if let Some(i) = &*cached {
            return Ok(i.clone());
        }
        #[derive(Deserialize)]
        struct AppInfo {
            slug: String,
        }
        #[derive(Deserialize)]
        struct User {
            id: u64,
        }
        let app: AppInfo = self
            .call(self.http.get(format!("{}/app", self.api)))
            .await?;
        let bot = format!("{}[bot]", app.slug);
        // A public endpoint, and it refuses an app JWT ("Bad credentials"):
        // ask without credentials. Done once, so the anonymous rate limit
        // doesn't matter.
        let resp = self
            .http
            .get(format!("{}/users/{bot}", self.api))
            .header("Accept", "application/vnd.github+json")
            .header("X-GitHub-Api-Version", "2022-11-28")
            .send()
            .await?;
        if !resp.status().is_success() {
            return Err(BrokerError::Upstream(format!(
                "looking up {bot}: {}",
                resp.status()
            )));
        }
        let user: User = resp.json().await?;
        let id = Identity {
            email: format!("{}+{bot}@users.noreply.github.com", user.id),
            name: bot,
            slug: app.slug,
        };
        *cached = Some(id.clone());
        Ok(id)
    }

    /// List installations again, unless that happened in the last
    /// [`RELIST_EVERY`]. The new map replaces the old only when the whole
    /// listing succeeded.
    async fn relist(&self) -> Result<(), BrokerError> {
        let _one = self.listing.lock().await;
        if self
            .lock()
            .listed_at
            .is_some_and(|t| t.elapsed() < RELIST_EVERY)
        {
            return Ok(());
        }
        self.lock().listed_at = Some(Instant::now());
        let mut fresh = HashMap::new();
        let mut granted = HashMap::new();
        for page in 1.. {
            let batch: Vec<Installation> = self
                .call(
                    self.http
                        .get(format!("{}/app/installations", self.api))
                        .query(&[("per_page", "100"), ("page", &page.to_string())]),
                )
                .await?;
            let done = batch.len() < 100;
            for i in batch {
                if let Some(p) = i.permissions {
                    granted.insert(i.id, p);
                }
                fresh.insert(i.account.login.to_lowercase(), (i.id, i.account.login));
            }
            if done {
                break;
            }
        }
        let mut st = self.lock();
        st.installations = fresh;
        st.granted = granted;
        st.misses.clear();
        Ok(())
    }

    /// The installation for `wanted` (else the only one), from what is known.
    fn pick(&self, wanted: Option<&str>) -> Result<Option<(u64, String)>, BrokerError> {
        let st = self.lock();
        match wanted {
            Some(o) => Ok(st.installations.get(&o.to_lowercase()).cloned()),
            None => match st.installations.len() {
                0 => Ok(None),
                1 => Ok(st.installations.values().next().cloned()),
                _ => {
                    let mut all: Vec<_> =
                        st.installations.values().map(|(_, l)| l.clone()).collect();
                    all.sort();
                    Err(BrokerError::Ambiguous(all.join(", ")))
                }
            },
        }
    }

    async fn installation(&self, wanted: Option<&str>) -> Result<(u64, String), BrokerError> {
        if let Some(found) = self.pick(wanted)? {
            return Ok(found);
        }
        let not_found = || match wanted {
            Some(o) => BrokerError::NotInstalled(o.to_owned()),
            None => BrokerError::NoInstallations,
        };
        // A recent miss for this owner: answer without asking GitHub.
        if let Some(o) = wanted {
            let st = self.lock();
            if st
                .misses
                .get(&o.to_lowercase())
                .is_some_and(|t| t.elapsed() < RELIST_EVERY)
            {
                return Err(not_found());
            }
        }
        // A newly installed account is found by listing again.
        self.relist().await?;
        match self.pick(wanted)? {
            Some(found) => Ok(found),
            None => {
                if let Some(o) = wanted {
                    let mut st = self.lock();
                    if st.misses.len() >= CACHE_CAP {
                        st.misses.retain(|_, t| t.elapsed() < RELIST_EVERY);
                        if st.misses.len() >= CACHE_CAP {
                            st.misses.clear();
                        }
                    }
                    st.misses.insert(o.to_lowercase(), Instant::now());
                }
                Err(not_found())
            }
        }
    }

    fn fresh_cached(&self, key: &Key) -> Option<Token> {
        let st = self.lock();
        let t = st.tokens.get(key)?;
        let left = (t.expires_at - Utc::now()).to_std().unwrap_or_default();
        (left > REFRESH_BEFORE).then(|| t.clone())
    }

    /// A token for the wanted owner's installation (else the default owner,
    /// else the only installation), limited to one repository when asked.
    pub async fn token(&self, want: &Want) -> Result<Token, BrokerError> {
        let wanted = want.owner.clone().or_else(|| self.default_owner.clone());
        let (id, login) = self.installation(wanted.as_deref()).await?;
        let key: Key = (id, want.repo.as_ref().map(|r| r.to_lowercase()));
        if let Some(t) = self.fresh_cached(&key) {
            return Ok(t);
        }
        let gate = self.lock().minting.entry(key.clone()).or_default().clone();
        let _minting = gate.lock().await;
        // Someone else may have minted it while we waited.
        if let Some(t) = self.fresh_cached(&key) {
            return Ok(t);
        }
        // Ask only for what this installation was granted: GitHub refuses the
        // whole request (422) when one permission is missing, e.g. an App
        // created without Issues.
        let granted = self.lock().granted.get(&id).cloned();
        let permissions = match &granted {
            Some(g) => narrow(&self.permissions, g),
            None => self.permissions.clone(),
        };
        if permissions.as_object().is_some_and(|m| m.is_empty()) {
            return Err(BrokerError::NoPermissions(login));
        }
        let mut body = json!({ "permissions": permissions });
        if let Some(repo) = &want.repo {
            body["repositories"] = json!([repo]);
        }
        let resp = self
            .send(
                self.http
                    .post(format!("{}/app/installations/{id}/access_tokens", self.api))
                    .json(&body),
            )
            .await?;
        // GitHub answers 422 for a repository the installation cannot reach
        // (and for permissions it lacks, which the narrowing above avoids
        // unless the listing is stale: that one is passed on as it is).
        if let Some(repo) = &want.repo
            && matches!(resp.status().as_u16(), 404 | 422)
        {
            let status = resp.status();
            let text = resp.text().await.unwrap_or_default();
            if text.contains("permissions") {
                return Err(BrokerError::Upstream(format!("{status}: {text}")));
            }
            return Err(BrokerError::RepoNotAccessible(login, repo.clone()));
        }
        let fresh: AccessToken = Self::decode(resp).await?;
        let t = Token {
            token: fresh.token,
            expires_at: fresh.expires_at,
            owner: login,
            repository: want.repo.clone(),
        };
        tracing::info!(
            owner = %t.owner,
            repository = ?t.repository,
            expires_at = %t.expires_at,
            "minted an installation token"
        );
        let mut st = self.lock();
        if st.tokens.len() >= CACHE_CAP {
            let now = Utc::now();
            st.tokens.retain(|_, t| t.expires_at > now);
            if st.tokens.len() >= CACHE_CAP {
                st.tokens.clear();
            }
            st.minting.retain(|_, g| Arc::strong_count(g) > 1);
        }
        st.tokens.insert(key, t.clone());
        Ok(t)
    }
}

/// `wanted` cut down to what `granted` allows: a permission the installation
/// lacks is dropped, and `write` becomes `read` where only read was granted.
pub fn narrow(wanted: &Value, granted: &Value) -> Value {
    let rank = |v: &Value| match v.as_str() {
        Some("read") => 1,
        Some("write") | Some("admin") => 2,
        _ => 0,
    };
    let mut out = serde_json::Map::new();
    if let (Some(w), Some(g)) = (wanted.as_object(), granted.as_object()) {
        for (k, v) in w {
            let have = g.get(k).map(rank).unwrap_or(0);
            match rank(v).min(have) {
                1 => out.insert(k.clone(), json!("read")),
                2 => out.insert(k.clone(), json!("write")),
                _ => None,
            };
        }
    }
    Value::Object(out)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn want_validates_owner_and_repo() {
        assert_eq!(Want::parse(None, None).unwrap(), Want::default());
        assert_eq!(
            Want::parse(Some("GKS-Tools"), None)
                .unwrap()
                .owner
                .as_deref(),
            Some("GKS-Tools")
        );
        let w = Want::parse(None, Some("tyevco/cluster-swap-rs")).unwrap();
        assert_eq!(w.owner.as_deref(), Some("tyevco"));
        assert_eq!(w.repo.as_deref(), Some("cluster-swap-rs"));
        assert!(Want::parse(Some("TYEVCO"), Some("tyevco/x.y_z")).is_ok());
        for (o, r) in [
            (Some("a/b"), None),
            (Some("a b"), None),
            (Some("../x"), None),
            (None, Some("noslash")),
            (None, Some("a/b/c")),
            (None, Some("a/..")),
            (None, Some("a/b?x=1")),
            (None, Some("a_b/c")),
            (Some("other"), Some("tyevco/x")),
        ] {
            assert!(
                matches!(Want::parse(o, r), Err(BrokerError::BadRequest(_))),
                "{o:?} {r:?}"
            );
        }
    }

    #[test]
    fn asks_only_for_what_the_installation_was_granted() {
        let granted = json!({"contents": "write", "pull_requests": "read", "metadata": "read", "checks": "write"});
        assert_eq!(
            narrow(&default_permissions(), &granted),
            json!({"contents": "write", "pull_requests": "read", "metadata": "read"})
        );
        assert_eq!(narrow(&default_permissions(), &json!({})), json!({}));
    }

    #[test]
    fn permissions_must_be_read_or_write() {
        let app = || {
            App::new(
                1,
                include_bytes!("../tests/test-app-key.pem"),
                "http://x",
                None,
            )
        };
        assert!(
            app()
                .unwrap()
                .with_permissions(json!({"contents": "read"}))
                .is_ok()
        );
        assert!(
            app()
                .unwrap()
                .with_permissions(json!({"contents": "admin"}))
                .is_err()
        );
        assert!(app().unwrap().with_permissions(json!([])).is_err());
        assert!(app().unwrap().with_permissions(json!({})).is_err());
    }
}
