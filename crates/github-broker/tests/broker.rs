//! The broker against a fake GitHub API that checks every app JWT with the
//! App's public key, the way GitHub does. tests/test-app-key.pem is a key
//! made for these tests only.

use std::sync::Arc;
use std::sync::atomic::{AtomicU32, Ordering};

use axum::extract::{Path, State};
use axum::http::{HeaderMap, StatusCode};
use axum::routing::{get, post};
use axum::{Json, Router};
use cluster_github_broker::github::{App, Identity, Token};
use cluster_github_broker::server::{AppState, router};
use jsonwebtoken::{Algorithm, DecodingKey, Validation};
use serde_json::{Value, json};

const APP_ID: u64 = 4242;
const KEY: &[u8] = include_bytes!("test-app-key.pem");
const PUB: &[u8] = include_bytes!("test-app-key.pub.pem");
const BROKER_TOKEN: &str = "pods-secret";

struct Fake {
    minted: AtomicU32,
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
    let fake = Arc::new(Fake {
        minted: AtomicU32::new(0),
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
            get(|h: HeaderMap| async move {
                check_jwt(&h).map(|_| {
                    Json(json!([
                        {"id": 1, "account": {"login": "GKS-Tools"}},
                        {"id": 2, "account": {"login": "tyevco"}}
                    ]))
                })
            }),
        )
        .route(
            "/app/installations/{id}/access_tokens",
            post(
                |State(f): State<Arc<Fake>>, h: HeaderMap, Path(id): Path<u64>| async move {
                    check_jwt(&h)?;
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
    let app = App::new(APP_ID, KEY, api, default_owner.map(str::to_owned)).unwrap();
    let state = Arc::new(AppState {
        app,
        token: BROKER_TOKEN.into(),
    });
    let l = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let url = format!("http://{}", l.local_addr().unwrap());
    tokio::spawn(async move { axum::serve(l, router(state)).await.unwrap() });
    url
}

async fn fetch(url: &str) -> (u16, Value) {
    let r = reqwest::Client::new()
        .get(url)
        .bearer_auth(BROKER_TOKEN)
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
    let err = app.token(Some("tyevco")).await.unwrap_err();
    assert!(err.to_string().contains("401"), "{err}");
}
