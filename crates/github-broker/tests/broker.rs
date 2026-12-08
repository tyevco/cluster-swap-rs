//! The broker against a fake GitHub API that checks every app JWT with the
//! App's public key, the way GitHub does. tests/test-app-key.pem is a key
//! made for these tests only.

use std::sync::atomic::{AtomicU32, Ordering};
use std::sync::{Arc, Mutex};

use axum::extract::{Path, State};
use axum::http::{HeaderMap, StatusCode};
use axum::routing::{get, post};
use axum::{Json, Router};
use cluster_github_broker::github::{App, Identity, Token, Want};
use cluster_github_broker::server::{AppState, router};
use cluster_k8s_auth::{DEFAULT_WORKER_SERVICE_ACCOUNT, FakeReviewer, Verifier};
use jsonwebtoken::{Algorithm, DecodingKey, Validation};
use serde_json::{Value, json};

const APP_ID: u64 = 4242;
const KEY: &[u8] = include_bytes!("test-app-key.pem");
const PUB: &[u8] = include_bytes!("test-app-key.pub.pem");
const BROKER_TOKEN: &str = "pods-secret";

struct Fake {
    minted: AtomicU32,
    listed: AtomicU32,
    /// The JSON body of each mint, in order.
    bodies: Mutex<Vec<Value>>,
}

fn check_jwt(h: &HeaderMap) -> Result<(), StatusCode> {
    let jwt = h
        .get("authorization")
        .and_then(|v| v.to_str().ok())
        .and_then(|v| v.strip_prefix("Bearer "))
        .ok_or(StatusCode::UNAUTHORIZED)?;
    let mut v = Validation::new(Algorithm::RS256);
    v.set_issuer(&[APP_ID.to_string()]);
    v.set_required_spec_claims(&["exp", "iss"]);
    jsonwebtoken::decode::<Value>(jwt, &DecodingKey::from_rsa_pem(PUB).unwrap(), &v)
        .map(|_| ())
        .map_err(|_| StatusCode::UNAUTHORIZED)
}

async fn fake_github() -> (String, Arc<Fake>) {
    fake_github_with(json!([
        {"id": 1, "account": {"login": "GKS-Tools"}, "permissions": {"contents": "write", "pull_requests": "write", "metadata": "read"}},
        {"id": 2, "account": {"login": "tyevco"}}
    ]))
    .await
}

/// A fake GitHub whose App is installed on `installations`.
async fn fake_github_with(installations: Value) -> (String, Arc<Fake>) {
    let fake = Arc::new(Fake {
        minted: AtomicU32::new(0),
        listed: AtomicU32::new(0),
        bodies: Mutex::new(Vec::new()),
    });
    let app = Router::new()
        .route(
            "/app",
            get(|h: HeaderMap| async move {
                check_jwt(&h).map(|_| Json(json!({"slug": "herdr-agents"})))
            }),
        )
        .route(
            "/users/{login}",
            get(|h: HeaderMap, Path(login): Path<String>| async move {
                // Like GitHub: an app JWT is only good on /app endpoints.
                if h.contains_key("authorization") {
                    return Err(StatusCode::UNAUTHORIZED);
                }
                if login == "herdr-agents[bot]" {
                    Ok(Json(json!({"id": 98765, "login": login})))
                } else {
                    Err(StatusCode::NOT_FOUND)
                }
            }),
        )
        .route(
            "/app/installations",
            get(move |State(f): State<Arc<Fake>>, h: HeaderMap| async move {
                f.listed.fetch_add(1, Ordering::SeqCst);
                check_jwt(&h).map(|_| Json(installations))
            }),
        )
        .route(
            "/app/installations/{id}/access_tokens",
            post(
                |State(f): State<Arc<Fake>>,
                 h: HeaderMap,
                 Path(id): Path<u64>,
                 Json(body): Json<Value>| async move {
                    check_jwt(&h)?;
                    // Like GitHub: a repository outside the installation is 422.
                    if let Some(repos) = body["repositories"].as_array()
                        && repos.iter().any(|r| r != "cluster-swap-rs")
                    {
                        return Err(StatusCode::UNPROCESSABLE_ENTITY);
                    }
                    f.bodies.lock().unwrap().push(body);
                    let n = f.minted.fetch_add(1, Ordering::SeqCst) + 1;
                    let exp = chrono::Utc::now() + chrono::Duration::hours(1);
                    Ok::<_, StatusCode>((
                        StatusCode::CREATED,
                        Json(json!({"token": format!("ghs_{id}_{n}"), "expires_at": exp})),
                    ))
                },
            ),
        )
        .with_state(fake.clone());
    let l = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let url = format!("http://{}", l.local_addr().unwrap());
    tokio::spawn(async move { axum::serve(l, app).await.unwrap() });
    (url, fake)
}

async fn broker(api: &str, default_owner: Option<&str>) -> String {
    broker_with(api, default_owner, Verifier::shared(BROKER_TOKEN.into())).await
}

/// `--auth k8s` with a fake TokenReview: `pod:<name>` is that pod's token,
/// BROKER_TOKEN the operator's.
async fn broker_k8s(api: &str) -> String {
    let auth = Verifier::k8s(
        Some(BROKER_TOKEN.into()),
        Arc::new(FakeReviewer::default()),
        "github-broker",
        DEFAULT_WORKER_SERVICE_ACCOUNT,
    );
    broker_with(api, None, auth).await
}

async fn broker_with(api: &str, default_owner: Option<&str>, auth: Verifier) -> String {
    let app = App::new(APP_ID, KEY, api, default_owner.map(str::to_owned)).unwrap();
    let state = Arc::new(AppState {
        app: app.into(),
        auth,
    });
    let l = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let url = format!("http://{}", l.local_addr().unwrap());
    tokio::spawn(async move { axum::serve(l, router(state)).await.unwrap() });
    url
}

async fn fetch(url: &str) -> (u16, Value) {
    fetch_as(url, BROKER_TOKEN).await
}

async fn fetch_as(url: &str, token: &str) -> (u16, Value) {
    let r = reqwest::Client::new()
        .get(url)
        .bearer_auth(token)
        .send()
        .await
        .unwrap();
    (r.status().as_u16(), r.json().await.unwrap_or(Value::Null))
}

#[tokio::test]
async fn tokens_per_owner_are_cached_until_near_expiry() {
    let (api, fake) = fake_github().await;
    let b = broker(&api, None).await;

    let (st, v) = fetch(&format!("{b}/v1/github/token?owner=gks-tools")).await;
    assert_eq!(st, 200, "{v}");
    let t: Token = serde_json::from_value(v).unwrap();
    assert_eq!(t.token, "ghs_1_1");
    assert_eq!(
        t.owner, "GKS-Tools",
        "owner matched case-insensitively, reported as GitHub spells it"
    );

    // Same installation again: cached, nothing minted.
    let (_, v) = fetch(&format!("{b}/v1/github/token?owner=GKS-TOOLS")).await;
    assert_eq!(v["token"], "ghs_1_1");
    assert_eq!(fake.minted.load(Ordering::SeqCst), 1);

    // Another account: its own installation and token.
    let (_, v) = fetch(&format!("{b}/v1/github/token?owner=tyevco")).await;
    assert_eq!(v["token"], "ghs_2_2");
}

#[tokio::test]
async fn owner_rules() {
    let (api, _) = fake_github().await;
    let b = broker(&api, None).await;
    // Two installations and no default: the pod must name one.
    let (st, v) = fetch(&format!("{b}/v1/github/token")).await;
    assert_eq!(st, 400);
    assert!(
        v["error"].as_str().unwrap().contains("GKS-Tools, tyevco"),
        "{v}"
    );
    // Not installed there.
    let (st, v) = fetch(&format!("{b}/v1/github/token?owner=someone-else")).await;
    assert_eq!(st, 404);
    assert!(
        v["error"].as_str().unwrap().contains("install it there"),
        "{v}"
    );

    // A default owner answers bare requests.
    let b = broker(&api, Some("tyevco")).await;
    let (st, v) = fetch(&format!("{b}/v1/github/token")).await;
    assert_eq!(st, 200);
    assert_eq!(v["owner"], "tyevco");
}

#[tokio::test]
async fn identity_is_the_apps_bot() {
    let (api, _) = fake_github().await;
    let b = broker(&api, None).await;
    let (st, v) = fetch(&format!("{b}/v1/github/identity")).await;
    assert_eq!(st, 200, "{v}");
    let id: Identity = serde_json::from_value(v).unwrap();
    assert_eq!(id.name, "herdr-agents[bot]");
    assert_eq!(id.email, "98765+herdr-agents[bot]@users.noreply.github.com");
}

#[tokio::test]
async fn pods_need_the_bearer_token() {
    let (api, _) = fake_github().await;
    let b = broker(&api, None).await;
    let r = reqwest::get(format!("{b}/v1/github/token?owner=tyevco"))
        .await
        .unwrap();
    assert_eq!(r.status(), 401);
    assert_eq!(
        reqwest::get(format!("{b}/healthz")).await.unwrap().status(),
        200
    );
}

#[tokio::test]
async fn a_wrong_key_is_refused_by_github() {
    let (api, _) = fake_github().await;
    // Any other RSA key: GitHub (the fake) rejects the JWT.
    let other = std::process::Command::new("openssl")
        .args(["genrsa", "2048"])
        .output()
        .unwrap()
        .stdout;
    let app = App::new(APP_ID, &other, &api, None).unwrap();
    let want = Want {
        owner: Some("tyevco".into()),
        repo: None,
    };
    let err = app.token(&want).await.unwrap_err();
    assert!(err.to_string().contains("401"), "{err}");
}

#[tokio::test]
async fn pods_authenticate_with_their_projected_token() {
    let (api, _) = fake_github().await;
    let b = broker_k8s(&api).await;
    let (st, v) = fetch_as(
        &format!("{b}/v1/github/token?owner=tyevco"),
        "pod:herdr-worker-0",
    )
    .await;
    assert_eq!(st, 200, "{v}");
    for bad in [
        "junk",
        "other-sa:herdr-worker-0",
        "wrong-aud:herdr-worker-0",
    ] {
        let (st, _) = fetch_as(&format!("{b}/v1/github/token?owner=tyevco"), bad).await;
        assert_eq!(st, 401, "{bad}");
    }
    let (st, _) = fetch_as(&format!("{b}/v1/github/token?owner=tyevco"), "unavailable").await;
    assert_eq!(st, 503);
    // The operator token still works.
    let (st, _) = fetch(&format!("{b}/v1/github/token?owner=tyevco")).await;
    assert_eq!(st, 200);
}

#[tokio::test]
async fn tokens_carry_a_fixed_permission_set_and_a_repo_scope() {
    let (api, fake) = fake_github().await;
    let b = broker_k8s(&api).await;
    let pod = "pod:herdr-worker-0";

    let (st, v) = fetch_as(
        &format!("{b}/v1/github/token?repo=tyevco/cluster-swap-rs"),
        pod,
    )
    .await;
    assert_eq!(st, 200, "{v}");
    let t: Token = serde_json::from_value(v).unwrap();
    assert_eq!(t.owner, "tyevco");
    assert_eq!(t.repository.as_deref(), Some("cluster-swap-rs"));
    {
        let bodies = fake.bodies.lock().unwrap();
        let body = bodies.last().unwrap();
        assert_eq!(body["repositories"], json!(["cluster-swap-rs"]));
        assert_eq!(
            body["permissions"],
            json!({"contents": "write", "pull_requests": "write", "metadata": "read", "issues": "write"})
        );
        assert!(body["permissions"].get("workflows").is_none());
        assert!(body["permissions"].get("administration").is_none());
    }

    // The owner-wide token is a separate cache entry, with the same
    // permissions and no repository list.
    let (_, v) = fetch_as(&format!("{b}/v1/github/token?owner=tyevco"), pod).await;
    assert_ne!(v["token"], t.token);
    assert!(v.get("repository").is_none());
    let body = fake.bodies.lock().unwrap().last().unwrap().clone();
    assert!(body.get("repositories").is_none());
    assert_eq!(body["permissions"]["contents"], "write");

    // Cached per (installation, repo).
    let (_, v) = fetch_as(
        &format!("{b}/v1/github/token?repo=TYEVCO/Cluster-Swap-RS"),
        pod,
    )
    .await;
    assert_eq!(v["token"], t.token);
    assert_eq!(fake.minted.load(Ordering::SeqCst), 2);

    // A repository the installation cannot reach.
    let (st, v) = fetch_as(&format!("{b}/v1/github/token?repo=tyevco/secret"), pod).await;
    assert_eq!(st, 404, "{v}");
}

#[tokio::test]
async fn owner_and_repo_are_validated() {
    let (api, fake) = fake_github().await;
    let b = broker_k8s(&api).await;
    for q in [
        "owner=a%2Fb",
        "owner=..",
        "repo=tyevco",
        "repo=tyevco/a/b",
        "repo=tyevco/..",
        "repo=ty_evco/x",
        "owner=gks-tools&repo=tyevco/cluster-swap-rs",
    ] {
        let (st, v) = fetch_as(&format!("{b}/v1/github/token?{q}"), "pod:p").await;
        assert_eq!(st, 400, "{q}: {v}");
    }
    assert_eq!(
        fake.listed.load(Ordering::SeqCst),
        0,
        "nothing reached GitHub"
    );
}

#[tokio::test]
async fn unknown_owners_do_not_hammer_github() {
    let (api, fake) = fake_github().await;
    let b = broker(&api, None).await;
    for i in 0..20 {
        let (st, _) = fetch(&format!("{b}/v1/github/token?owner=nobody-{}", i % 3)).await;
        assert_eq!(st, 404);
    }
    assert_eq!(
        fake.listed.load(Ordering::SeqCst),
        1,
        "installations listed once a minute at most"
    );
    // Known owners are still served from the listing.
    let (st, _) = fetch(&format!("{b}/v1/github/token?owner=tyevco")).await;
    assert_eq!(st, 200);
    assert_eq!(fake.listed.load(Ordering::SeqCst), 1);
}

#[tokio::test]
async fn tokens_ask_only_for_permissions_the_installation_has() {
    let (api, fake) = fake_github().await;
    let b = broker_k8s(&api).await;
    let (st, v) = fetch_as(
        &format!("{b}/v1/github/token?repo=gks-tools/cluster-swap-rs"),
        "pod:herdr-worker-0",
    )
    .await;
    assert_eq!(st, 200, "{v}");
    let bodies = fake.bodies.lock().unwrap();
    // GKS-Tools was installed without Issues: GitHub would refuse it.
    assert_eq!(
        bodies.last().unwrap()["permissions"],
        json!({"contents": "write", "pull_requests": "write", "metadata": "read"})
    );
}

/// A second App (an enterprise App can't be installed on a personal
/// account): the token comes from whichever App is installed on the owner,
/// the first one first; a request with no owner goes to the first.
#[tokio::test]
async fn a_second_app_serves_owners_the_first_isnt_installed_on() {
    let (org_api, org) =
        fake_github_with(json!([{"id": 1, "account": {"login": "GKS-Tools"}}])).await;
    let (me_api, me) = fake_github_with(json!([{"id": 7, "account": {"login": "tycoff"}}])).await;
    let apps = cluster_github_broker::github::Apps::new(vec![
        App::new(APP_ID, KEY, &org_api, Some("GKS-Tools".into())).unwrap(),
        App::new(APP_ID, KEY, &me_api, None).unwrap(),
    ])
    .unwrap();
    let state = Arc::new(AppState {
        app: apps,
        auth: Verifier::shared(BROKER_TOKEN.into()),
    });
    let l = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let url = format!("http://{}", l.local_addr().unwrap());
    tokio::spawn(async move { axum::serve(l, router(state)).await.unwrap() });

    let (code, body) = fetch(&format!(
        "{url}/v1/github/token?repo=tycoff/cluster-swap-rs"
    ))
    .await;
    assert_eq!(code, 200, "{body}");
    assert!(
        body["token"].as_str().unwrap().starts_with("ghs_7_"),
        "{body}"
    );
    assert_eq!(me.minted.load(Ordering::SeqCst), 1);

    let (code, body) = fetch(&format!("{url}/v1/github/token?owner=GKS-Tools")).await;
    assert_eq!(code, 200, "{body}");
    assert!(
        body["token"].as_str().unwrap().starts_with("ghs_1_"),
        "{body}"
    );
    // No owner: the first App's default owner.
    let (code, body) = fetch(&format!("{url}/v1/github/token")).await;
    assert_eq!(code, 200, "{body}");
    assert!(
        body["token"].as_str().unwrap().starts_with("ghs_1_"),
        "{body}"
    );
    // The same installation's token, cached: one mint.
    assert_eq!(org.minted.load(Ordering::SeqCst), 1);

    // Neither App is installed there: not found.
    let (code, _) = fetch(&format!("{url}/v1/github/token?owner=someone-else")).await;
    assert_eq!(code, 404);
}
