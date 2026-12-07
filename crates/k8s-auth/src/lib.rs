//! Who is calling: a worker pod, identified by its projected ServiceAccount
//! token, or the operator, holding the shared token.
//!
//! Every worker pod runs as one ServiceAccount (`herdr-worker`) and gets a
//! projected token per service, its audience the service's name. A server
//! asks the API server about a presented token with a `TokenReview` and
//! accepts it only when it is authenticated, bound to this service's
//! audience, issued to the worker ServiceAccount, and bound to a pod; the
//! pod's name (`user.extra["authentication.kubernetes.io/pod-name"]`) is the
//! caller's identity. A pod name a request carries anywhere else must equal
//! it.
//!
//! The shared token stays the operator's credential, with full access. It is
//! never placed in a worker pod.
//!
//! Verdicts are cached for a minute, keyed by the SHA-256 of the token (the
//! token itself is never kept), in a bounded cache. A failed `TokenReview`
//! call is never cached.

use std::collections::{BTreeMap, HashMap};
use std::fmt;
use std::future::Future;
use std::pin::Pin;
use std::str::FromStr;
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use sha2::{Digest, Sha256};

/// `user.extra` key carrying the name of the pod a token is bound to.
pub const POD_NAME_EXTRA: &str = "authentication.kubernetes.io/pod-name";

/// Default worker identity (`--worker-service-account`).
pub const DEFAULT_WORKER_SERVICE_ACCOUNT: &str = "system:serviceaccount:herdr:herdr-worker";

/// How long an accepted token's verdict is reused.
pub const ACCEPT_TTL: Duration = Duration::from_secs(60);
/// How long a refused token's verdict is reused (keeps a bad token from
/// turning every request into a `TokenReview`).
pub const REFUSE_TTL: Duration = Duration::from_secs(10);
/// Most verdicts kept at once.
pub const CACHE_CAP: usize = 4096;

/// An authenticated caller.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Caller {
    /// The shared token: full access.
    Operator,
    /// A worker pod, by name.
    Pod(String),
}

impl Caller {
    /// The pod a request acts for: a pod acts only for itself (`named`, when
    /// given, must be its own name); the operator acts for the pod it names.
    pub fn pod_for(&self, named: Option<&str>) -> Result<String, Forbidden> {
        match (self, named) {
            (Caller::Pod(me), None) => Ok(me.clone()),
            (Caller::Pod(me), Some(n)) if n == me => Ok(me.clone()),
            (Caller::Pod(me), Some(n)) => {
                Err(Forbidden(format!("pod {me} may not act for pod {n}")))
            }
            (Caller::Operator, Some(n)) => Ok(n.to_owned()),
            (Caller::Operator, None) => Err(Forbidden("name a pod".into())),
        }
    }

    pub fn is_operator(&self) -> bool {
        matches!(self, Caller::Operator)
    }

    pub fn pod(&self) -> Option<&str> {
        match self {
            Caller::Pod(p) => Some(p),
            Caller::Operator => None,
        }
    }
}

impl fmt::Display for Caller {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Caller::Operator => f.write_str("operator"),
            Caller::Pod(p) => write!(f, "pod {p}"),
        }
    }
}

/// The caller may not do this (HTTP 403).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Forbidden(pub String);

impl fmt::Display for Forbidden {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.0)
    }
}

/// `--auth`: how callers are authenticated.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum AuthMode {
    /// Projected ServiceAccount tokens (TokenReview), plus the operator token.
    K8s,
    /// The shared token only; every holder is the operator (tests, local runs).
    Shared,
}

impl FromStr for AuthMode {
    type Err = String;
    fn from_str(s: &str) -> Result<Self, String> {
        match s.to_ascii_lowercase().as_str() {
            "k8s" => Ok(AuthMode::K8s),
            "shared" => Ok(AuthMode::Shared),
            _ => Err(format!("unknown auth mode {s:?}: k8s or shared")),
        }
    }
}

impl fmt::Display for AuthMode {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(match self {
            AuthMode::K8s => "k8s",
            AuthMode::Shared => "shared",
        })
    }
}

/// Accept `ns:name` or the full `system:serviceaccount:ns:name`.
pub fn service_account_username(sa: &str) -> String {
    if sa.starts_with("system:serviceaccount:") {
        sa.to_owned()
    } else {
        format!("system:serviceaccount:{sa}")
    }
}

/// The ServiceAccounts a worker token may belong to (`--worker-service-account`):
/// a comma-separated list, each `ns:name` or the full username. A name
/// ending in `*` admits every ServiceAccount of that namespace whose name
/// starts with the rest (herdr's lane 2 pools: `herdr:herdr-pool-*`, one
/// ServiceAccount per pool); the `*` covers at least one character and
/// never a `:`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct WorkerAccounts(Vec<String>);

impl WorkerAccounts {
    pub fn parse(list: &str) -> Self {
        WorkerAccounts(
            list.split(',')
                .map(str::trim)
                .filter(|s| !s.is_empty())
                .map(service_account_username)
                .collect(),
        )
    }

    /// Whether `username` (a `TokenReview`'s) is one of them.
    pub fn matches(&self, username: &str) -> bool {
        self.0.iter().any(|w| match w.strip_suffix('*') {
            Some(prefix) => username
                .strip_prefix(prefix)
                .is_some_and(|rest| !rest.is_empty() && !rest.contains(':')),
            None => w == username,
        })
    }
}

/// What a `TokenReview` said about a token (its `status`).
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Review {
    pub authenticated: bool,
    pub audiences: Vec<String>,
    pub username: String,
    pub extra: BTreeMap<String, Vec<String>>,
    pub error: Option<String>,
}

pub type BoxFuture<'a, T> = Pin<Box<dyn Future<Output = T> + Send + 'a>>;

/// Asks the API server about a token. [`KubeReviewer`] in production; a fake
/// in tests.
pub trait Reviewer: Send + Sync {
    fn review<'a>(
        &'a self,
        token: &'a str,
        audience: &'a str,
    ) -> BoxFuture<'a, Result<Review, String>>;
}

/// `TokenReview` through the Kubernetes API (needs `create` on
/// `authentication.k8s.io/tokenreviews`).
pub struct KubeReviewer(pub kube::Client);

impl Reviewer for KubeReviewer {
    fn review<'a>(
        &'a self,
        token: &'a str,
        audience: &'a str,
    ) -> BoxFuture<'a, Result<Review, String>> {
        use k8s_openapi::api::authentication::v1::{TokenReview, TokenReviewSpec};
        Box::pin(async move {
            let api: kube::Api<TokenReview> = kube::Api::all(self.0.clone());
            let req = TokenReview {
                spec: TokenReviewSpec {
                    token: token.to_owned(),
                    audiences: Some(vec![audience.to_owned()]),
                },
                ..Default::default()
            };
            let out = api
                .create(&kube::api::PostParams::default(), &req)
                .await
                .map_err(|e| format!("TokenReview failed: {e}"))?;
            let st = out.status.unwrap_or_default();
            let user = st.user.unwrap_or_default();
            Ok(Review {
                authenticated: st.authenticated.unwrap_or(false),
                audiences: st.audiences.unwrap_or_default(),
                username: user.username.unwrap_or_default(),
                extra: user.extra.unwrap_or_default(),
                error: st.error,
            })
        })
    }
}

/// Why a reviewed token was refused (logged, never shown in detail).
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Refusal {
    NotAuthenticated(Option<String>),
    WrongAudience,
    WrongServiceAccount(String),
    NoPod,
}

impl fmt::Display for Refusal {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Refusal::NotAuthenticated(e) => {
                write!(f, "not authenticated ({})", e.as_deref().unwrap_or("-"))
            }
            Refusal::WrongAudience => f.write_str("token not bound to this service's audience"),
            Refusal::WrongServiceAccount(u) => write!(f, "not the worker service account ({u})"),
            Refusal::NoPod => f.write_str("token not bound to a pod"),
        }
    }
}

/// The decision on a review: the pod it names, or why not. Pure, so the
/// rules are unit-tested.
pub fn decide(r: &Review, audience: &str, workers: &WorkerAccounts) -> Result<String, Refusal> {
    if !r.authenticated {
        return Err(Refusal::NotAuthenticated(r.error.clone()));
    }
    // An authenticator that ignores audiences leaves `status.audiences`
    // empty: such a token is not audience-bound, so it is refused.
    if !r.audiences.iter().any(|a| a == audience) {
        return Err(Refusal::WrongAudience);
    }
    if !workers.matches(&r.username) {
        return Err(Refusal::WrongServiceAccount(r.username.clone()));
    }
    let pod = r
        .extra
        .get(POD_NAME_EXTRA)
        .and_then(|v| v.first())
        .map(|p| p.trim())
        .filter(|p| valid_pod_name(p))
        .ok_or(Refusal::NoPod)?;
    Ok(pod.to_owned())
}

/// A DNS-1123 subdomain, as pod names are.
pub fn valid_pod_name(pod: &str) -> bool {
    !pod.is_empty()
        && pod.len() <= 253
        && pod
            .bytes()
            .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'-' || b == b'.')
}

/// Authentication failed.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum AuthError {
    /// No or a bad credential (HTTP 401).
    Unauthorized,
    /// The API server could not be asked (HTTP 503); retry.
    Unavailable(String),
}

impl fmt::Display for AuthError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            AuthError::Unauthorized => f.write_str("missing or invalid bearer token"),
            AuthError::Unavailable(e) => write!(f, "cannot verify the token right now: {e}"),
        }
    }
}

type Verdict = Option<String>;

struct PodAuth {
    reviewer: Arc<dyn Reviewer>,
    audience: String,
    workers: WorkerAccounts,
    cache: Mutex<HashMap<[u8; 32], (Instant, Verdict)>>,
}

/// Turns a request's bearer token into a [`Caller`].
pub struct Verifier {
    operator_token: Option<String>,
    pods: Option<PodAuth>,
    /// No authentication at all: every request is the operator.
    insecure: bool,
}

impl Verifier {
    /// `--auth shared`: only the operator token is accepted.
    pub fn shared(operator_token: String) -> Self {
        Verifier {
            operator_token: Some(operator_token),
            pods: None,
            insecure: false,
        }
    }

    /// No authentication (local testing only): everyone is the operator.
    pub fn insecure() -> Self {
        Verifier {
            operator_token: None,
            pods: None,
            insecure: true,
        }
    }

    /// `--auth k8s`: worker pods by projected token, plus the operator token
    /// when one is configured.
    pub fn k8s(
        operator_token: Option<String>,
        reviewer: Arc<dyn Reviewer>,
        audience: &str,
        worker_service_account: &str,
    ) -> Self {
        Verifier {
            operator_token: operator_token.filter(|t| !t.is_empty()),
            pods: Some(PodAuth {
                reviewer,
                audience: audience.to_owned(),
                workers: WorkerAccounts::parse(worker_service_account),
                cache: Mutex::new(HashMap::new()),
            }),
            insecure: false,
        }
    }

    /// Whether pod identities are in force (else every caller is the operator).
    pub fn per_pod(&self) -> bool {
        self.pods.is_some()
    }

    /// Authenticate an `Authorization` header value.
    pub async fn authenticate(&self, authorization: Option<&str>) -> Result<Caller, AuthError> {
        if self.insecure {
            return Ok(Caller::Operator);
        }
        let token = authorization
            .and_then(|v| v.strip_prefix("Bearer "))
            .map(str::trim)
            .filter(|t| !t.is_empty())
            .ok_or(AuthError::Unauthorized)?;
        if let Some(op) = &self.operator_token
            && constant_time_eq(token.as_bytes(), op.as_bytes())
        {
            return Ok(Caller::Operator);
        }
        let Some(pods) = &self.pods else {
            return Err(AuthError::Unauthorized);
        };
        // Projected tokens are JWTs of a few hundred bytes to a few KB.
        if token.len() > 16 * 1024 {
            return Err(AuthError::Unauthorized);
        }
        let key: [u8; 32] = Sha256::digest(token.as_bytes()).into();
        let now = Instant::now();
        if let Some(v) = pods.cached(&key, now) {
            return v.map(Caller::Pod).ok_or(AuthError::Unauthorized);
        }
        let review = pods
            .reviewer
            .review(token, &pods.audience)
            .await
            .map_err(AuthError::Unavailable)?;
        let verdict = match decide(&review, &pods.audience, &pods.workers) {
            Ok(pod) => Some(pod),
            Err(why) => {
                tracing::info!(reason = %why, "refused a bearer token");
                None
            }
        };
        pods.store(key, verdict.clone(), now);
        verdict.map(Caller::Pod).ok_or(AuthError::Unauthorized)
    }
}

impl PodAuth {
    fn cached(&self, key: &[u8; 32], now: Instant) -> Option<Verdict> {
        let cache = self.cache.lock().unwrap_or_else(|e| e.into_inner());
        let (at, v) = cache.get(key)?;
        let ttl = if v.is_some() { ACCEPT_TTL } else { REFUSE_TTL };
        (now.duration_since(*at) < ttl).then(|| v.clone())
    }

    fn store(&self, key: [u8; 32], v: Verdict, now: Instant) {
        let mut cache = self.cache.lock().unwrap_or_else(|e| e.into_inner());
        if cache.len() >= CACHE_CAP {
            cache.retain(|_, (at, v)| {
                let ttl = if v.is_some() { ACCEPT_TTL } else { REFUSE_TTL };
                now.duration_since(*at) < ttl
            });
            if cache.len() >= CACHE_CAP {
                cache.clear();
            }
        }
        cache.insert(key, (now, v));
    }

    #[cfg(test)]
    fn cache_len(&self) -> usize {
        self.cache.lock().unwrap().len()
    }
}

pub fn constant_time_eq(a: &[u8], b: &[u8]) -> bool {
    a.len() == b.len() && a.iter().zip(b).fold(0u8, |acc, (x, y)| acc | (x ^ y)) == 0
}

/// A [`Reviewer`] answering from a table, for tests of the services built on
/// this crate: token `pod:<name>` is a valid worker token for `<name>`
/// (bound to whatever audience is asked), `other-sa:<name>` is another
/// ServiceAccount's, `wrong-aud:<name>` is bound to another audience, and
/// anything else is unauthenticated.
pub struct FakeReviewer {
    pub calls: std::sync::atomic::AtomicUsize,
    pub worker_username: String,
}

impl Default for FakeReviewer {
    fn default() -> Self {
        FakeReviewer {
            calls: Default::default(),
            worker_username: DEFAULT_WORKER_SERVICE_ACCOUNT.into(),
        }
    }
}

impl Reviewer for FakeReviewer {
    fn review<'a>(
        &'a self,
        token: &'a str,
        audience: &'a str,
    ) -> BoxFuture<'a, Result<Review, String>> {
        self.calls.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
        Box::pin(async move {
            if token == "unavailable" {
                return Err("api server down".into());
            }
            let review = |username: &str, aud: &str, pod: &str| Review {
                authenticated: true,
                audiences: vec![aud.to_owned()],
                username: username.to_owned(),
                extra: [(POD_NAME_EXTRA.to_owned(), vec![pod.to_owned()])].into(),
                error: None,
            };
            Ok(if let Some(p) = token.strip_prefix("pod:") {
                review(&self.worker_username, audience, p)
            } else if let Some(p) = token.strip_prefix("other-sa:") {
                review("system:serviceaccount:herdr:default", audience, p)
            } else if let Some(p) = token.strip_prefix("wrong-aud:") {
                review(&self.worker_username, "something-else", p)
            } else {
                Review {
                    error: Some("invalid bearer token".into()),
                    ..Default::default()
                }
            })
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::atomic::Ordering;

    const AUD: &str = "cluster-swap";

    fn good() -> Review {
        Review {
            authenticated: true,
            audiences: vec![AUD.into()],
            username: DEFAULT_WORKER_SERVICE_ACCOUNT.into(),
            extra: [(POD_NAME_EXTRA.to_owned(), vec!["herdr-worker-0".to_owned()])].into(),
            error: None,
        }
    }

    #[test]
    fn decide_accepts_only_a_pod_bound_worker_token_for_this_audience() {
        assert_eq!(
            decide(&good(), AUD, &workers()),
            Ok("herdr-worker-0".into())
        );

        let mut r = good();
        r.authenticated = false;
        assert!(matches!(
            decide(&r, AUD, &workers()),
            Err(Refusal::NotAuthenticated(_))
        ));

        let mut r = good();
        r.audiences = vec!["github-broker".into()];
        assert_eq!(decide(&r, AUD, &workers()), Err(Refusal::WrongAudience));
        r.audiences.clear();
        assert_eq!(
            decide(&r, AUD, &workers()),
            Err(Refusal::WrongAudience),
            "an authenticator that ignores audiences is not trusted"
        );

        let mut r = good();
        r.username = "system:serviceaccount:herdr:cluster-swap-controller".into();
        assert!(matches!(
            decide(&r, AUD, &workers()),
            Err(Refusal::WrongServiceAccount(_))
        ));

        let mut r = good();
        r.extra.clear();
        assert_eq!(
            decide(&r, AUD, &workers()),
            Err(Refusal::NoPod),
            "a token not bound to a pod (a TokenRequest without a pod) is refused"
        );
        r.extra
            .insert(POD_NAME_EXTRA.into(), vec!["Bad_Name".into()]);
        assert_eq!(decide(&r, AUD, &workers()), Err(Refusal::NoPod));
    }

    fn workers() -> WorkerAccounts {
        WorkerAccounts::parse(DEFAULT_WORKER_SERVICE_ACCOUNT)
    }

    #[test]
    fn worker_accounts_list_and_prefix() {
        let w = WorkerAccounts::parse(" herdr:herdr-worker , herdr:herdr-pool-* ,,");
        for ok in [
            "system:serviceaccount:herdr:herdr-worker",
            "system:serviceaccount:herdr:herdr-pool-agent-review",
            "system:serviceaccount:herdr:herdr-pool-a",
        ] {
            assert!(w.matches(ok), "{ok}");
        }
        for no in [
            "system:serviceaccount:herdr:herdr-pool-",
            "system:serviceaccount:herdr:herdr-pool-a:x",
            "system:serviceaccount:other:herdr-pool-a",
            "system:serviceaccount:herdr:herdr-worker-x",
            "system:serviceaccount:herdr:herdr-runner-a",
            "system:serviceaccount:herdr:herdr-",
            "",
        ] {
            assert!(!w.matches(no), "{no}");
        }
        assert!(
            !WorkerAccounts::parse("").matches(""),
            "an empty list admits nobody"
        );
        assert_eq!(
            WorkerAccounts::parse(DEFAULT_WORKER_SERVICE_ACCOUNT),
            workers()
        );

        let mut r = good();
        r.username = "system:serviceaccount:herdr:herdr-pool-review".into();
        assert!(matches!(
            decide(&r, AUD, &workers()),
            Err(Refusal::WrongServiceAccount(_))
        ));
        assert_eq!(decide(&r, AUD, &w), Ok("herdr-worker-0".into()));
    }

    #[test]
    fn service_account_forms() {
        assert_eq!(
            service_account_username("herdr:herdr-worker"),
            DEFAULT_WORKER_SERVICE_ACCOUNT
        );
        assert_eq!(
            service_account_username(DEFAULT_WORKER_SERVICE_ACCOUNT),
            DEFAULT_WORKER_SERVICE_ACCOUNT
        );
        assert_eq!("K8S".parse::<AuthMode>(), Ok(AuthMode::K8s));
        assert!("none".parse::<AuthMode>().is_err());
    }

    #[test]
    fn pod_for_rules() {
        let me = Caller::Pod("p1".into());
        assert_eq!(me.pod_for(None), Ok("p1".into()));
        assert_eq!(me.pod_for(Some("p1")), Ok("p1".into()));
        assert!(me.pod_for(Some("p2")).is_err());
        assert_eq!(Caller::Operator.pod_for(Some("p2")), Ok("p2".into()));
        assert!(Caller::Operator.pod_for(None).is_err());
    }

    fn verifier(fake: Arc<FakeReviewer>) -> Verifier {
        Verifier::k8s(
            Some("operator-secret".into()),
            fake,
            AUD,
            DEFAULT_WORKER_SERVICE_ACCOUNT,
        )
    }

    #[tokio::test]
    async fn verifier_maps_tokens_to_callers_and_caches() {
        let fake = Arc::new(FakeReviewer::default());
        let v = verifier(fake.clone());
        assert_eq!(
            v.authenticate(Some("Bearer operator-secret")).await,
            Ok(Caller::Operator)
        );
        assert_eq!(fake.calls.load(Ordering::SeqCst), 0);
        assert_eq!(
            v.authenticate(Some("Bearer pod:p1")).await,
            Ok(Caller::Pod("p1".into()))
        );
        assert_eq!(
            v.authenticate(Some("Bearer pod:p1")).await,
            Ok(Caller::Pod("p1".into()))
        );
        assert_eq!(fake.calls.load(Ordering::SeqCst), 1, "verdict cached");
        for bad in [
            "Bearer other-sa:p1",
            "Bearer wrong-aud:p1",
            "Bearer junk",
            "Basic pod:p1",
            "Bearer ",
        ] {
            assert_eq!(
                v.authenticate(Some(bad)).await,
                Err(AuthError::Unauthorized),
                "{bad}"
            );
        }
        assert_eq!(v.authenticate(None).await, Err(AuthError::Unauthorized));
        let before = fake.calls.load(Ordering::SeqCst);
        assert_eq!(
            v.authenticate(Some("Bearer junk")).await,
            Err(AuthError::Unauthorized)
        );
        assert_eq!(
            fake.calls.load(Ordering::SeqCst),
            before,
            "refusals cached too"
        );
        // An API failure is not a verdict: not cached, reported as such.
        assert!(matches!(
            v.authenticate(Some("Bearer unavailable")).await,
            Err(AuthError::Unavailable(_))
        ));
        assert!(matches!(
            v.authenticate(Some("Bearer unavailable")).await,
            Err(AuthError::Unavailable(_))
        ));
        assert_eq!(fake.calls.load(Ordering::SeqCst), before + 2);
    }

    #[tokio::test]
    async fn cache_is_bounded_and_keyed_by_hash() {
        let fake = Arc::new(FakeReviewer::default());
        let v = verifier(fake);
        for i in 0..(CACHE_CAP + 10) {
            let _ = v.authenticate(Some(&format!("Bearer pod:p{i}"))).await;
        }
        let pods = v.pods.as_ref().unwrap();
        assert!(pods.cache_len() <= CACHE_CAP);
    }

    #[tokio::test]
    async fn shared_and_insecure_modes() {
        let v = Verifier::shared("s".into());
        assert!(!v.per_pod());
        assert_eq!(v.authenticate(Some("Bearer s")).await, Ok(Caller::Operator));
        assert_eq!(
            v.authenticate(Some("Bearer pod:p1")).await,
            Err(AuthError::Unauthorized)
        );
        assert_eq!(
            Verifier::insecure().authenticate(None).await,
            Ok(Caller::Operator)
        );
        // k8s mode without an operator token: only pods.
        let v = Verifier::k8s(
            None,
            Arc::new(FakeReviewer::default()),
            AUD,
            DEFAULT_WORKER_SERVICE_ACCOUNT,
        );
        assert_eq!(
            v.authenticate(Some("Bearer ")).await,
            Err(AuthError::Unauthorized)
        );
    }
}
