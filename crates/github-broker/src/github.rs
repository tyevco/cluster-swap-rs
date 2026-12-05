//! The GitHub App side: app JWTs, installations, installation tokens, and
//! the App's bot identity.
//!
//! An installation token is good for an hour; one is cached per installation
//! and minted again 10 minutes before it expires. Minting happens under one
//! lock, so many pods asking at once cause one request to GitHub.

use std::collections::HashMap;
use std::time::Duration;

use chrono::{DateTime, Utc};
use jsonwebtoken::{Algorithm, EncodingKey, Header};
use serde::{Deserialize, Serialize};
use tokio::sync::Mutex;

/// Minted again when less than this is left.
const REFRESH_BEFORE: Duration = Duration::from_secs(600);

#[derive(Debug, thiserror::Error)]
pub enum BrokerError {
    #[error("the GitHub App is not installed on {0}; install it there first")]
    NotInstalled(String),
    #[error("the App is installed on several accounts ({0}); ask for one with ?owner=")]
    Ambiguous(String),
    #[error("the GitHub App is not installed anywhere yet")]
    NoInstallations,
    #[error("GitHub: {0}")]
    Upstream(String),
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

pub struct App {
    id: u64,
    key: EncodingKey,
    api: String,
    default_owner: Option<String>,
    http: reqwest::Client,
    state: Mutex<State>,
}

#[derive(Default)]
struct State {
    /// lowercased account login -> (installation id, login as GitHub spells it)
    installations: HashMap<String, (u64, String)>,
    tokens: HashMap<u64, Token>,
    identity: Option<Identity>,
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
            http: reqwest::Client::builder()
                .user_agent("cluster-github-broker")
                .timeout(Duration::from_secs(20))
                .build()?,
            state: Mutex::new(State::default()),
        })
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

    async fn call<T: for<'de> Deserialize<'de>>(
        &self,
        req: reqwest::RequestBuilder,
    ) -> Result<T, BrokerError> {
        let resp = req
            .bearer_auth(self.jwt()?)
            .header("Accept", "application/vnd.github+json")
            .header("X-GitHub-Api-Version", "2022-11-28")
            .send()
            .await?;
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

    pub async fn identity(&self) -> Result<Identity, BrokerError> {
        let mut st = self.state.lock().await;
        if let Some(i) = &st.identity {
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
        st.identity = Some(id.clone());
        Ok(id)
    }

    async fn refresh_installations(&self, st: &mut State) -> Result<(), BrokerError> {
        st.installations.clear();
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
                st.installations
                    .insert(i.account.login.to_lowercase(), (i.id, i.account.login));
            }
            if done {
                break;
            }
        }
        Ok(())
    }

    /// A token for `owner`'s installation (else the default owner, else the
    /// only installation).
    pub async fn token(&self, owner: Option<&str>) -> Result<Token, BrokerError> {
        let mut st = self.state.lock().await;
        let wanted = owner
            .filter(|o| !o.is_empty())
            .map(str::to_owned)
            .or_else(|| self.default_owner.clone());

        let pick = |st: &State| -> Result<Option<(u64, String)>, BrokerError> {
            match &wanted {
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
        };
        // A newly installed account is found by listing again on a miss.
        let (id, login) = match pick(&st)? {
            Some(found) => found,
            None => {
                self.refresh_installations(&mut st).await?;
                match pick(&st)? {
                    Some(found) => found,
                    None => {
                        return Err(match &wanted {
                            Some(o) => BrokerError::NotInstalled(o.clone()),
                            None => BrokerError::NoInstallations,
                        });
                    }
                }
            }
        };

        if let Some(t) = st.tokens.get(&id) {
            let left = (t.expires_at - Utc::now()).to_std().unwrap_or_default();
            if left > REFRESH_BEFORE {
                return Ok(t.clone());
            }
        }
        let fresh: AccessToken = self
            .call(
                self.http
                    .post(format!("{}/app/installations/{id}/access_tokens", self.api)),
            )
            .await?;
        let t = Token {
            token: fresh.token,
            expires_at: fresh.expires_at,
            owner: login,
        };
        tracing::info!(owner = %t.owner, expires_at = %t.expires_at, "minted an installation token");
        st.tokens.insert(id, t.clone());
        Ok(t)
    }
}
