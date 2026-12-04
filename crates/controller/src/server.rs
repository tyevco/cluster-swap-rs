//! HTTP API for agents and the `cswap` CLI (routes in `cluster_swap_proto::api`).

use std::convert::Infallible;
use std::sync::Arc;

use axum::extract::{Path, Query, Request, State};
use axum::http::{StatusCode, header};
use axum::middleware::{self, Next};
use axum::response::sse::{Event, KeepAlive, Sse};
use axum::response::{IntoResponse, Response};
use axum::routing::{get, post};
use axum::{Json, Router};
use chrono::{Duration, Utc};
use cluster_swap_proto::{
    ClusterStatus, ErrorBody, LEASE_EVENT, LeaseEvent, LeaseResponse, REASON_MANUAL, RotateRequest,
    SyncTokenRequest, SyncTokenResponse, UseRequest,
};
use futures::Stream;
use serde::Deserialize;
use tokio::sync::broadcast::error::RecvError;

use crate::refresher::{SyncOutcome, sync_token};
use crate::state::{Shared, cooldown_patch};

type AppState = Arc<Shared>;

pub fn router(shared: Arc<Shared>) -> Router {
    let api = Router::new()
        .route("/v1/stream", get(stream))
        .route("/v1/status", get(status))
        .route("/v1/pods/{pod}/rotate", post(rotate))
        .route("/v1/pods/{pod}/use", post(use_slot))
        .route("/v1/accounts/{uuid}/sync-token", post(sync))
        .layer(middleware::from_fn_with_state(shared.clone(), auth));
    Router::new()
        .route("/healthz", get(|| async { "ok" }))
        .merge(api)
        .with_state(shared)
}

fn error(status: StatusCode, msg: impl Into<String>) -> Response {
    (status, Json(ErrorBody { error: msg.into() })).into_response()
}

async fn auth(State(shared): State<AppState>, req: Request, next: Next) -> Response {
    if let Some(token) = &shared.cfg.token {
        let presented = req
            .headers()
            .get(header::AUTHORIZATION)
            .and_then(|v| v.to_str().ok())
            .and_then(|v| v.strip_prefix("Bearer "));
        if !presented.is_some_and(|p| constant_time_eq(p.as_bytes(), token.as_bytes())) {
            return error(StatusCode::UNAUTHORIZED, "missing or wrong bearer token");
        }
    }
    next.run(req).await
}

fn constant_time_eq(a: &[u8], b: &[u8]) -> bool {
    a.len() == b.len() && a.iter().zip(b).fold(0u8, |acc, (x, y)| acc | (x ^ y)) == 0
}

fn valid_pod_name(pod: &str) -> bool {
    !pod.is_empty()
        && pod.len() <= 253
        && pod
            .bytes()
            .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'-' || b == b'.')
}

#[derive(Deserialize)]
struct StreamQuery {
    pod: String,
}

/// Decrements the pod's connection count when the SSE stream is dropped.
struct Connection {
    shared: AppState,
    pod: String,
}

impl Drop for Connection {
    fn drop(&mut self) {
        let mut st = self.shared.lock();
        if let Some(n) = st.connected.get_mut(&self.pod) {
            *n = n.saturating_sub(1);
            if *n == 0 {
                st.connected.remove(&self.pod);
            }
        }
        st.drop_pod_if_gone(&self.pod);
        tracing::info!(pod = self.pod, "agent disconnected");
    }
}

fn sse_event(ev: &LeaseEvent) -> Event {
    Event::default()
        .event(LEASE_EVENT)
        .data(serde_json::to_string(ev).unwrap_or_default())
}

async fn stream(
    State(shared): State<AppState>,
    Query(q): Query<StreamQuery>,
) -> Result<Sse<impl Stream<Item = Result<Event, Infallible>>>, Response> {
    if !valid_pod_name(&q.pod) {
        return Err(error(StatusCode::BAD_REQUEST, "invalid pod name"));
    }
    let pod = q.pod;
    let mut rx = shared.wake.subscribe();
    {
        let mut st = shared.lock();
        *st.connected.entry(pod.clone()).or_default() += 1;
        st.leases.register_pod(&pod);
    }
    tracing::info!(pod, "agent connected");
    shared.reconcile_now().await;
    let guard = Connection {
        shared: shared.clone(),
        pod: pod.clone(),
    };
    let s = async_stream::stream! {
        let _guard = guard;
        let mut last = shared.lock().event_for(&pod);
        yield Ok(sse_event(&last));
        loop {
            match rx.recv().await {
                Ok(p) if p != pod => continue,
                Ok(_) | Err(RecvError::Lagged(_)) => {
                    let ev = shared.lock().event_for(&pod);
                    if ev != last {
                        yield Ok(sse_event(&ev));
                        last = ev;
                    }
                }
                Err(RecvError::Closed) => break,
            }
        }
    };
    Ok(Sse::new(s).keep_alive(KeepAlive::default()))
}

async fn status(State(shared): State<AppState>) -> Json<ClusterStatus> {
    Json(shared.lock().leases.status(Utc::now()))
}

/// A pod neither watched nor streaming would hold a lease nobody releases.
fn unknown_pod() -> Response {
    error(
        StatusCode::NOT_FOUND,
        "unknown pod: it must match the pod selector or run `cswap-agent daemon`",
    )
}

async fn rotate(
    State(shared): State<AppState>,
    Path(pod): Path<String>,
    body: Option<Json<RotateRequest>>,
) -> Response {
    if !valid_pod_name(&pod) {
        return error(StatusCode::BAD_REQUEST, "invalid pod name");
    }
    let req = body.map(|Json(b)| b).unwrap_or_default();
    let now = Utc::now();
    let rate_limited = req.reason.as_deref() != Some(REASON_MANUAL);
    // Never shorter than a minute (a reset already past would re-offer the
    // account at once), never longer than a week.
    let reset_at = req
        .reset_at
        .unwrap_or(now + Duration::seconds(shared.cfg.default_cooldown_secs))
        .clamp(now + Duration::minutes(1), now + Duration::days(7));
    let (fx, lease) = {
        let mut st = shared.lock();
        if !st.is_live(&pod) {
            return unknown_pod();
        }
        let before = st
            .leases
            .lease_of(&pod)
            .map(|a| (a.account_uuid.clone(), a.secret_name.clone()));
        let changes = st.leases.rotate(
            &pod,
            req.current_account_uuid.as_deref(),
            rate_limited,
            reset_at,
            now,
        );
        let mut fx = shared.settle(&mut st, changes, now);
        if rate_limited
            && let Some((uuid, secret)) = before
            && let Some(until) = st.leases.account(&uuid).and_then(|a| a.cooldown_until)
            && until > now
        {
            tracing::info!(pod, secret, %until, "account rate-limited; cooling cluster-wide");
            fx.secret_patches.push((secret, cooldown_patch(until)));
        }
        (fx, st.leases.lease_view(&pod))
    };
    shared.publish(fx).await;
    Json(LeaseResponse { lease }).into_response()
}

async fn use_slot(
    State(shared): State<AppState>,
    Path(pod): Path<String>,
    Json(req): Json<UseRequest>,
) -> Response {
    if !valid_pod_name(&pod) {
        return error(StatusCode::BAD_REQUEST, "invalid pod name");
    }
    let now = Utc::now();
    let result = {
        let mut st = shared.lock();
        if !st.is_live(&pod) {
            return unknown_pod();
        }
        st.leases
            .use_slot(&pod, &req.slot_name, now)
            .map(|changes| {
                (
                    shared.settle(&mut st, changes, now),
                    st.leases.lease_view(&pod),
                )
            })
    };
    match result {
        Ok((fx, lease)) => {
            shared.publish(fx).await;
            Json(LeaseResponse { lease }).into_response()
        }
        Err(e) => error(StatusCode::CONFLICT, e.to_string()),
    }
}

async fn sync(
    State(shared): State<AppState>,
    Path(uuid): Path<String>,
    Json(req): Json<SyncTokenRequest>,
) -> Response {
    match sync_token(&shared, &uuid, req.credentials_json).await {
        SyncOutcome::Adopted => Json(SyncTokenResponse { adopted: true }).into_response(),
        SyncOutcome::Kept => Json(SyncTokenResponse { adopted: false }).into_response(),
        SyncOutcome::UnknownAccount => error(StatusCode::NOT_FOUND, "unknown account"),
        SyncOutcome::Unusable => error(StatusCode::BAD_REQUEST, "credential has no access token"),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::config::Config;
    use crate::lease_manager::Account;
    use axum::body::Body;
    use axum::http::Request as HttpRequest;
    use tower::ServiceExt;

    fn acct(n: &str, exp_ms: i64) -> Account {
        let creds = format!(
            r#"{{"claudeAiOauth":{{"accessToken":"t-{n}","refreshToken":"r","expiresAt":{exp_ms}}}}}"#
        );
        Account {
            secret_name: format!("s-{n}"),
            slot_name: n.into(),
            account_uuid: format!("u-{n}"),
            email: None,
            priority: 10,
            is_fallback: false,
            max_pods: 1,
            cooldown_until: None,
            token_healthy: true,
            last_error: None,
            token_expires_at: cluster_swap_proto::token_expires_at(&creds),
            credentials_json: creds,
            oauth_account_json: format!(r#"{{"accountUuid":"u-{n}"}}"#),
        }
    }

    fn shared_with(token: Option<&str>) -> Arc<Shared> {
        let mut cfg = Config::for_tests();
        cfg.token = token.map(str::to_owned);
        let shared = Shared::new(cfg, "test".into(), None);
        {
            let mut st = shared.lock();
            st.leases.upsert_account(acct("a", 1_900_000_000_000));
            st.leases.upsert_account(acct("b", 1_900_000_000_000));
            st.watched_pods.insert("p1".into());
            st.leases.register_pod("p1");
        }
        shared
    }

    async fn call(
        app: &Router,
        method: &str,
        uri: &str,
        body: Option<&str>,
        token: Option<&str>,
    ) -> (StatusCode, String) {
        let mut req = HttpRequest::builder().method(method).uri(uri);
        if let Some(t) = token {
            req = req.header("authorization", format!("Bearer {t}"));
        }
        let req = match body {
            Some(b) => req
                .header("content-type", "application/json")
                .body(Body::from(b.to_owned())),
            None => req.body(Body::empty()),
        }
        .unwrap();
        let resp = app.clone().oneshot(req).await.unwrap();
        let status = resp.status();
        let bytes = axum::body::to_bytes(resp.into_body(), 1 << 20)
            .await
            .unwrap();
        (status, String::from_utf8(bytes.to_vec()).unwrap())
    }

    #[tokio::test]
    async fn auth_is_enforced() {
        let app = router(shared_with(Some("secret")));
        assert_eq!(
            call(&app, "GET", "/v1/status", None, None).await.0,
            StatusCode::UNAUTHORIZED
        );
        assert_eq!(
            call(&app, "GET", "/v1/status", None, Some("nope")).await.0,
            StatusCode::UNAUTHORIZED
        );
        assert_eq!(
            call(&app, "GET", "/v1/status", None, Some("secret"))
                .await
                .0,
            StatusCode::OK
        );
        assert_eq!(
            call(&app, "GET", "/healthz", None, None).await.0,
            StatusCode::OK
        );
    }

    #[tokio::test]
    async fn rotate_use_and_status() {
        let shared = shared_with(None);
        let app = router(shared.clone());
        // First rotate of an unknown pod just places it.
        let (s, body) = call(
            &app,
            "POST",
            "/v1/pods/p1/rotate",
            Some(r#"{"reason":"manual"}"#),
            None,
        )
        .await;
        assert_eq!(s, StatusCode::OK);
        let r: LeaseResponse = serde_json::from_str(&body).unwrap();
        let first = r.lease.unwrap().slot_name;

        // Rate limit: cools the account and moves the pod.
        let (_, body) = call(&app, "POST", "/v1/pods/p1/rotate", Some("{}"), None).await;
        let r: LeaseResponse = serde_json::from_str(&body).unwrap();
        assert_ne!(r.lease.unwrap().slot_name, first);

        let (s, _) = call(
            &app,
            "POST",
            "/v1/pods/p1/use",
            Some(&format!(r#"{{"slot_name":"{first}"}}"#)),
            None,
        )
        .await;
        assert_eq!(s, StatusCode::CONFLICT, "cooling slot is refused");

        let (_, body) = call(&app, "GET", "/v1/status", None, None).await;
        let st: ClusterStatus = serde_json::from_str(&body).unwrap();
        assert_eq!(st.leases.len(), 1);
        assert!(st.accounts.iter().any(|a| a.cooldown_until.is_some()));
        assert!(!body.contains("t-a"), "status never carries tokens");

        assert_eq!(
            call(&app, "POST", "/v1/pods/stranger/rotate", None, None)
                .await
                .0,
            StatusCode::NOT_FOUND,
            "a pod neither watched nor streaming gets no lease"
        );
        assert!(shared.lock().leases.lease_of("stranger").is_none());
        assert_eq!(
            call(&app, "POST", "/v1/pods/Bad_Name/rotate", None, None)
                .await
                .0,
            StatusCode::BAD_REQUEST
        );
    }

    #[tokio::test]
    async fn sync_token_adopts_only_newer() {
        let shared = shared_with(None);
        let app = router(shared.clone());
        let older = r#"{"credentials_json":"{\"claudeAiOauth\":{\"accessToken\":\"x\",\"expiresAt\":1800000000000}}"}"#;
        let (s, body) = call(
            &app,
            "POST",
            "/v1/accounts/u-a/sync-token",
            Some(older),
            None,
        )
        .await;
        assert_eq!(s, StatusCode::OK);
        assert!(body.contains("false"));
        let newer = r#"{"credentials_json":"{\"claudeAiOauth\":{\"accessToken\":\"y\",\"expiresAt\":1950000000000}}"}"#;
        let (_, body) = call(
            &app,
            "POST",
            "/v1/accounts/u-a/sync-token",
            Some(newer),
            None,
        )
        .await;
        assert!(body.contains("true"));
        assert!(
            shared
                .lock()
                .leases
                .account("u-a")
                .unwrap()
                .credentials_json
                .contains("\"y\"")
        );
        assert_eq!(
            call(
                &app,
                "POST",
                "/v1/accounts/nope/sync-token",
                Some(newer),
                None
            )
            .await
            .0,
            StatusCode::NOT_FOUND
        );
    }

    #[tokio::test]
    async fn stream_sends_current_lease_first() {
        use futures::StreamExt;
        let shared = shared_with(None);
        let app = router(shared.clone());
        let req = HttpRequest::builder()
            .uri("/v1/stream?pod=p9")
            .body(Body::empty())
            .unwrap();
        let resp = app.oneshot(req).await.unwrap();
        assert_eq!(resp.status(), StatusCode::OK);
        let mut body = resp.into_body().into_data_stream();
        let chunk = body.next().await.unwrap().unwrap();
        let text = String::from_utf8(chunk.to_vec()).unwrap();
        assert!(text.contains("event: lease"), "{text}");
        assert!(text.contains(r#""type":"assigned""#), "{text}");
        assert_eq!(shared.lock().connected.get("p9"), Some(&1));
        drop(body);
        assert_eq!(shared.lock().connected.get("p9"), None);
        assert!(
            shared.lock().leases.lease_of("p9").is_none(),
            "unwatched pod released on disconnect"
        );
    }
}
