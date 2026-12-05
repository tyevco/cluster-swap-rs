//! HTTP API for agents and the `cswap` CLI (routes in `cluster_swap_proto::api`).

use std::convert::Infallible;
use std::sync::Arc;

use axum::extract::{Path, Query, Request, State};
use axum::http::{StatusCode, header};
use axum::middleware::{self, Next};
use axum::response::sse::{Event, KeepAlive, Sse};
use axum::response::{IntoResponse, Response};
use axum::routing::{get, post};
use axum::{Extension, Json, Router};
use chrono::{Duration, Utc};
use cluster_k8s_auth::{AuthError, Caller, valid_pod_name};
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

/// Most lease streams one pod may hold open at once (the agent needs one;
/// a reconnect may briefly overlap the old one).
pub const MAX_STREAMS_PER_POD: usize = 4;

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

/// Authenticate the bearer token and attach the [`Caller`] to the request.
async fn auth(State(shared): State<AppState>, mut req: Request, next: Next) -> Response {
    let presented = req
        .headers()
        .get(header::AUTHORIZATION)
        .and_then(|v| v.to_str().ok())
        .map(str::to_owned);
    match shared.auth.authenticate(presented.as_deref()).await {
        Ok(caller) => {
            req.extensions_mut().insert(caller);
            next.run(req).await
        }
        Err(AuthError::Unauthorized) => {
            error(StatusCode::UNAUTHORIZED, "missing or invalid bearer token")
        }
        Err(e @ AuthError::Unavailable(_)) => {
            tracing::warn!(error = %e, "token verification unavailable");
            error(
                StatusCode::SERVICE_UNAVAILABLE,
                "cannot verify the token right now",
            )
        }
    }
}

/// The pod a request acts for: a worker pod only ever for itself, whatever
/// name the request carries; the operator for the pod it names.
fn acting_pod(caller: &Caller, named: Option<&str>) -> Result<String, Response> {
    if let Some(n) = named
        && !valid_pod_name(n)
    {
        return Err(error(StatusCode::BAD_REQUEST, "invalid pod name"));
    }
    caller.pod_for(named).map_err(|e| {
        let status = if caller.is_operator() {
            StatusCode::BAD_REQUEST
        } else {
            tracing::warn!(%caller, named, "refused: a pod acting for another pod");
            StatusCode::FORBIDDEN
        };
        error(status, e.to_string())
    })
}

#[derive(Deserialize)]
struct StreamQuery {
    /// Optional for a worker pod (its token names it); must match when given.
    pod: Option<String>,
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
    Extension(caller): Extension<Caller>,
    Query(q): Query<StreamQuery>,
) -> Result<Sse<impl Stream<Item = Result<Event, Infallible>>>, Response> {
    let pod = acting_pod(&caller, q.pod.as_deref())?;
    let mut rx = shared.wake.subscribe();
    {
        let mut st = shared.lock();
        // A worker pod streams only while the pod watcher knows it: a name
        // alone never registers a pod or draws a lease.
        if !caller.is_operator() && !st.watched_pods.contains(&pod) {
            tracing::warn!(pod, "refused a stream from a pod outside the selector");
            return Err(error(
                StatusCode::FORBIDDEN,
                "this pod does not match the controller's pod selector",
            ));
        }
        let open = st.connected.get(&pod).copied().unwrap_or(0);
        if open >= MAX_STREAMS_PER_POD {
            return Err(error(
                StatusCode::TOO_MANY_REQUESTS,
                format!("pod {pod} already holds {open} lease streams"),
            ));
        }
        *st.connected.entry(pod.clone()).or_default() += 1;
        st.leases.register_pod(&pod);
    }
    tracing::info!(pod, %caller, "agent connected");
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

/// The operator sees everything; a worker pod sees its own lease and
/// account plus pool-wide counts.
async fn status(
    State(shared): State<AppState>,
    Extension(caller): Extension<Caller>,
) -> Json<ClusterStatus> {
    let st = shared.lock();
    Json(match &caller {
        Caller::Operator => st.leases.status(Utc::now()),
        Caller::Pod(pod) => st.leases.status_for_pod(pod, Utc::now()),
    })
}

/// A pod neither watched nor streaming would hold a lease nobody releases.
fn unknown_pod() -> Response {
    error(
        StatusCode::NOT_FOUND,
        "unknown pod: it must match the pod selector or run `cswap-agent daemon`",
    )
}

fn too_many_moves(pod: &str) -> Response {
    tracing::warn!(pod, "refused a move: over the pod's hourly limit");
    error(
        StatusCode::TOO_MANY_REQUESTS,
        "this pod has moved too often in the last hour",
    )
}

async fn rotate(
    State(shared): State<AppState>,
    Extension(caller): Extension<Caller>,
    Path(pod): Path<String>,
    body: Option<Json<RotateRequest>>,
) -> Response {
    let pod = match acting_pod(&caller, Some(&pod)) {
        Ok(p) => p,
        Err(r) => return r,
    };
    let req = body.map(|Json(b)| b).unwrap_or_default();
    let now = Utc::now();
    let mut rate_limited = req.reason.as_deref() != Some(REASON_MANUAL);
    // Never shorter than a minute (a reset already past would re-offer the
    // account at once), never longer than MAX_COOLDOWN_SECS.
    let cfg = &shared.cfg;
    let reset_at = req
        .reset_at
        .unwrap_or(now + Duration::seconds(cfg.default_cooldown_secs))
        .clamp(
            now + Duration::minutes(1),
            now + Duration::seconds(cfg.max_cooldown_secs.max(60)),
        );
    let (fx, lease) = {
        let mut st = shared.lock();
        if !st.is_live(&pod) {
            return unknown_pod();
        }
        // A worker pod's reports are rate-limited: past the limit a report
        // only moves the pod, so one pod cannot cool the pool. Its moves are
        // capped too, since each hands it another account's credential.
        if !caller.is_operator() {
            if rate_limited
                && !st.reports.allow(
                    &pod,
                    now,
                    Duration::seconds(cfg.rate_limit_report_interval_secs),
                    cfg.rate_limit_reports_per_hour,
                )
            {
                tracing::warn!(
                    pod,
                    "rate-limit report over the pod's limit; moving it without a cooldown"
                );
                rate_limited = false;
            }
            if !rate_limited
                && !st
                    .moves
                    .allow(&pod, now, Duration::zero(), cfg.pod_moves_per_hour)
            {
                return too_many_moves(&pod);
            }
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
    Extension(caller): Extension<Caller>,
    Path(pod): Path<String>,
    Json(req): Json<UseRequest>,
) -> Response {
    let pod = match acting_pod(&caller, Some(&pod)) {
        Ok(p) => p,
        Err(r) => return r,
    };
    let now = Utc::now();
    let result = {
        let mut st = shared.lock();
        if !st.is_live(&pod) {
            return unknown_pod();
        }
        if !caller.is_operator()
            && !st
                .moves
                .allow(&pod, now, Duration::zero(), shared.cfg.pod_moves_per_hour)
        {
            return too_many_moves(&pod);
        }
        tracing::info!(pod, %caller, slot = req.slot_name, "pin requested");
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
    Extension(caller): Extension<Caller>,
    Path(uuid): Path<String>,
    Json(req): Json<SyncTokenRequest>,
) -> Response {
    if let Caller::Pod(pod) = &caller {
        let leasing = shared
            .lock()
            .leases
            .lease_of(pod)
            .is_some_and(|a| a.account_uuid == uuid);
        if !leasing {
            tracing::warn!(
                pod,
                "refused a token sync for an account the pod does not lease"
            );
            return error(
                StatusCode::FORBIDDEN,
                "this pod does not lease that account",
            );
        }
    }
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
    use cluster_k8s_auth::{FakeReviewer, Verifier};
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
        let auth = match token {
            Some(t) => Verifier::shared(t.into()),
            None => Verifier::insecure(),
        };
        shared_auth(auth)
    }

    /// `--auth k8s` with a fake TokenReview: `pod:<name>` is that pod's
    /// token, `operator` the operator's.
    fn shared_k8s() -> Arc<Shared> {
        shared_auth(Verifier::k8s(
            Some("operator".into()),
            Arc::new(FakeReviewer::default()),
            "cluster-swap",
            cluster_k8s_auth::DEFAULT_WORKER_SERVICE_ACCOUNT,
        ))
    }

    fn shared_auth(auth: Verifier) -> Arc<Shared> {
        let shared = Shared::new(Config::for_tests(), auth, "test".into(), None);
        {
            let mut st = shared.lock();
            st.leases.upsert_account(acct("a", 1_900_000_000_000));
            st.leases.upsert_account(acct("b", 1_900_000_000_000));
            st.leases.upsert_account(acct("c", 1_900_000_000_000));
            for p in ["p1", "p2"] {
                st.watched_pods.insert(p.into());
                st.leases.register_pod(p);
            }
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
        assert_eq!(st.leases.len(), 2);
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

    async fn get_with(app: &Router, uri: &str, token: &str) -> (StatusCode, String) {
        call(app, "GET", uri, None, Some(token)).await
    }

    /// Open a stream and return its status (the body is dropped at once).
    async fn open_stream(app: &Router, uri: &str, token: &str) -> (StatusCode, Option<Body>) {
        let req = HttpRequest::builder()
            .uri(uri)
            .header("authorization", format!("Bearer {token}"))
            .body(Body::empty())
            .unwrap();
        let resp = app.clone().oneshot(req).await.unwrap();
        let status = resp.status();
        (status, Some(resp.into_body()))
    }

    #[tokio::test]
    async fn k8s_auth_rejects_bad_tokens() {
        let app = router(shared_k8s());
        for t in [
            None,
            Some("junk"),
            Some("other-sa:p1"),
            Some("wrong-aud:p1"),
        ] {
            assert_eq!(
                call(&app, "GET", "/v1/status", None, t).await.0,
                StatusCode::UNAUTHORIZED,
                "{t:?}"
            );
        }
        assert_eq!(
            call(&app, "GET", "/v1/status", None, Some("unavailable"))
                .await
                .0,
            StatusCode::SERVICE_UNAVAILABLE
        );
        assert_eq!(
            get_with(&app, "/v1/status", "operator").await.0,
            StatusCode::OK
        );
    }

    #[tokio::test]
    async fn a_pod_streams_only_as_itself_and_only_when_watched() {
        let shared = shared_k8s();
        let app = router(shared.clone());
        // Someone else's name: refused, and nothing is registered for it.
        let (s, _) = open_stream(&app, "/v1/stream?pod=p2", "pod:p1").await;
        assert_eq!(s, StatusCode::FORBIDDEN);
        // A pod the watcher does not know: refused, no lease drawn.
        let (s, _) = open_stream(&app, "/v1/stream?pod=intruder", "pod:intruder").await;
        assert_eq!(s, StatusCode::FORBIDDEN);
        let (s, _) = open_stream(&app, "/v1/stream", "pod:intruder").await;
        assert_eq!(s, StatusCode::FORBIDDEN);
        assert!(shared.lock().leases.lease_of("intruder").is_none());
        assert!(!shared.lock().leases.pods().any(|p| p == "intruder"));

        // Its own name, given or not.
        let (s, b1) = open_stream(&app, "/v1/stream", "pod:p1").await;
        assert_eq!(s, StatusCode::OK);
        let (s, _b2) = open_stream(&app, "/v1/stream?pod=p1", "pod:p1").await;
        assert_eq!(s, StatusCode::OK);
        let mut held = vec![b1, _b2];
        for _ in 2..MAX_STREAMS_PER_POD {
            let (s, b) = open_stream(&app, "/v1/stream", "pod:p1").await;
            assert_eq!(s, StatusCode::OK);
            held.push(b);
        }
        let (s, _) = open_stream(&app, "/v1/stream", "pod:p1").await;
        assert_eq!(
            s,
            StatusCode::TOO_MANY_REQUESTS,
            "streams per pod are capped"
        );
        drop(held);
        assert_eq!(shared.lock().connected.get("p1"), None);
    }

    #[tokio::test]
    async fn a_pod_rotates_and_pins_only_itself() {
        let shared = shared_k8s();
        shared.reconcile_now().await;
        let app = router(shared.clone());
        let p2_before = shared.lock().leases.lease_view("p2");
        for uri in ["/v1/pods/p2/rotate", "/v1/pods/p2/use"] {
            let (s, _) = call(
                &app,
                "POST",
                uri,
                Some(r#"{"slot_name":"c","reason":"rate_limit"}"#),
                Some("pod:p1"),
            )
            .await;
            assert_eq!(s, StatusCode::FORBIDDEN, "{uri}");
        }
        assert_eq!(shared.lock().leases.lease_view("p2"), p2_before);
        assert!(
            shared
                .lock()
                .leases
                .accounts()
                .all(|a| a.cooldown_until.is_none())
        );

        // Its own pod: allowed, within max_pods.
        let p2_slot = p2_before.unwrap().slot_name;
        let (s, body) = call(
            &app,
            "POST",
            "/v1/pods/p1/use",
            Some(&format!(r#"{{"slot_name":"{p2_slot}"}}"#)),
            Some("pod:p1"),
        )
        .await;
        assert_eq!(s, StatusCode::CONFLICT, "p2's slot is full: {body}");
        let (s, _) = call(
            &app,
            "POST",
            "/v1/pods/p1/use",
            Some(r#"{"slot_name":"c"}"#),
            Some("pod:p1"),
        )
        .await;
        assert_eq!(s, StatusCode::OK);
        assert_eq!(shared.lock().leases.lease_of("p1").unwrap().slot_name, "c");
        // The operator acts for any pod.
        let (s, _) = call(
            &app,
            "POST",
            "/v1/pods/p2/rotate",
            Some(r#"{"reason":"manual"}"#),
            Some("operator"),
        )
        .await;
        assert_eq!(s, StatusCode::OK);
    }

    #[tokio::test]
    async fn a_pod_sees_only_its_own_account_in_status() {
        let shared = shared_k8s();
        shared.reconcile_now().await;
        let app = router(shared.clone());
        let mine = shared
            .lock()
            .leases
            .lease_of("p1")
            .unwrap()
            .account_uuid
            .clone();
        let theirs = shared
            .lock()
            .leases
            .lease_of("p2")
            .unwrap()
            .account_uuid
            .clone();
        let (s, body) = get_with(&app, "/v1/status", "pod:p1").await;
        assert_eq!(s, StatusCode::OK);
        let st: ClusterStatus = serde_json::from_str(&body).unwrap();
        assert_eq!(st.accounts.len(), 1);
        assert_eq!(st.accounts[0].account_uuid, mine);
        assert!(!body.contains(&theirs), "{body}");
        assert!(!body.contains("p2"), "{body}");
        assert_eq!(st.pool.unwrap().accounts, 3);

        let (_, body) = get_with(&app, "/v1/status", "operator").await;
        let st: ClusterStatus = serde_json::from_str(&body).unwrap();
        assert_eq!(st.accounts.len(), 3);
        assert_eq!(st.leases.len(), 2);
    }

    #[tokio::test]
    async fn a_pod_syncs_only_the_account_it_leases() {
        let shared = shared_k8s();
        shared.reconcile_now().await;
        let app = router(shared.clone());
        let theirs = shared
            .lock()
            .leases
            .lease_of("p2")
            .unwrap()
            .account_uuid
            .clone();
        let newer = r#"{"credentials_json":"{\"claudeAiOauth\":{\"accessToken\":\"y\",\"expiresAt\":1950000000000}}"}"#;
        let (s, _) = call(
            &app,
            "POST",
            &format!("/v1/accounts/{theirs}/sync-token"),
            Some(newer),
            Some("pod:p1"),
        )
        .await;
        assert_eq!(s, StatusCode::FORBIDDEN);
        assert!(
            !shared
                .lock()
                .leases
                .account(&theirs)
                .unwrap()
                .credentials_json
                .contains("\"y\"")
        );
    }

    #[tokio::test]
    async fn a_pods_reports_are_capped_in_length_and_rate() {
        let shared = shared_k8s();
        shared.reconcile_now().await;
        let app = router(shared.clone());
        let far = (Utc::now() + Duration::days(7)).to_rfc3339();
        let report = format!(r#"{{"reason":"rate_limit","reset_at":"{far}"}}"#);
        let first = shared
            .lock()
            .leases
            .lease_of("p1")
            .unwrap()
            .account_uuid
            .clone();
        let (s, _) = call(
            &app,
            "POST",
            "/v1/pods/p1/rotate",
            Some(&report),
            Some("pod:p1"),
        )
        .await;
        assert_eq!(s, StatusCode::OK);
        let until = shared
            .lock()
            .leases
            .account(&first)
            .unwrap()
            .cooldown_until
            .unwrap();
        assert!(
            until <= Utc::now() + Duration::seconds(shared.cfg.max_cooldown_secs),
            "a week-long reset is clamped: {until}"
        );

        // A second report at once cools nothing more; it only moves the pod.
        let second = shared
            .lock()
            .leases
            .lease_of("p1")
            .unwrap()
            .account_uuid
            .clone();
        let (s, _) = call(
            &app,
            "POST",
            "/v1/pods/p1/rotate",
            Some(&report),
            Some("pod:p1"),
        )
        .await;
        assert_eq!(s, StatusCode::OK);
        assert!(
            shared
                .lock()
                .leases
                .account(&second)
                .unwrap()
                .cooldown_until
                .is_none(),
            "the throttled report did not cool {second}"
        );
        // The operator is not throttled.
        let (s, _) = call(
            &app,
            "POST",
            "/v1/pods/p2/rotate",
            Some(&report),
            Some("operator"),
        )
        .await;
        assert_eq!(s, StatusCode::OK);
        let (s, _) = call(
            &app,
            "POST",
            "/v1/pods/p2/rotate",
            Some(&report),
            Some("operator"),
        )
        .await;
        assert_eq!(s, StatusCode::OK);
    }

    #[tokio::test]
    async fn a_pods_moves_are_capped() {
        let shared = shared_k8s();
        shared.reconcile_now().await;
        let app = router(shared.clone());
        let next = Some(r#"{"reason":"manual"}"#);
        for _ in 0..shared.cfg.pod_moves_per_hour {
            let (s, _) = call(&app, "POST", "/v1/pods/p1/rotate", next, Some("pod:p1")).await;
            assert_eq!(s, StatusCode::OK);
        }
        let (s, _) = call(&app, "POST", "/v1/pods/p1/rotate", next, Some("pod:p1")).await;
        assert_eq!(s, StatusCode::TOO_MANY_REQUESTS);
        let (s, _) = call(
            &app,
            "POST",
            "/v1/pods/p1/use",
            Some(r#"{"slot_name":"c"}"#),
            Some("pod:p1"),
        )
        .await;
        assert_eq!(s, StatusCode::TOO_MANY_REQUESTS);
    }
}
