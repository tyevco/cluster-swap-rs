//! HTTP API for pods. Every `/v1` route needs a bearer token: a worker pod's
//! projected ServiceAccount token (audience `github-broker`, checked with a
//! TokenReview), or the operator's shared token.
//!
//! | endpoint | reply |
//! |---|---|
//! | `GET /v1/github/token?owner=<login>` | [`Token`] for that account's installation |
//! | `GET /v1/github/token?repo=<owner>/<name>` | [`Token`] limited to that one repository |
//! | `GET /v1/github/identity` | [`Identity`]: the bot's git name and email |
//!
//! Each token issued is logged with the pod it went to and its owner and
//! repository (never the token).

use std::sync::Arc;

use axum::extract::{Query, Request, State};
use axum::http::{StatusCode, header};
use axum::middleware::{self, Next};
use axum::response::{IntoResponse, Response};
use axum::routing::get;
use axum::{Extension, Json, Router};
use cluster_k8s_auth::{AuthError, Caller, Verifier};
use serde::Deserialize;

use crate::github::{Apps, BrokerError, Identity, Token, Want};

pub struct AppState {
    pub app: Apps,
    pub auth: Verifier,
}

pub fn router(state: Arc<AppState>) -> Router {
    let v1 = Router::new()
        .route("/github/token", get(token))
        .route("/github/identity", get(identity))
        .layer(middleware::from_fn_with_state(state.clone(), require_token));
    Router::new()
        .route("/healthz", get(|| async { "ok" }))
        .nest("/v1", v1)
        .with_state(state)
}

#[derive(Deserialize)]
struct TokenQuery {
    owner: Option<String>,
    /// `owner/name`: limit the token to this one repository.
    repo: Option<String>,
}

async fn token(
    State(s): State<Arc<AppState>>,
    Extension(caller): Extension<Caller>,
    Query(q): Query<TokenQuery>,
) -> Result<Json<Token>, ApiError> {
    let want = Want::parse(q.owner.as_deref(), q.repo.as_deref())?;
    let t = s.app.token(&want).await?;
    tracing::info!(
        %caller,
        owner = %t.owner,
        repository = t.repository.as_deref().unwrap_or("*"),
        expires_at = %t.expires_at,
        "issued a token"
    );
    Ok(Json(t))
}

async fn identity(State(s): State<Arc<AppState>>) -> Result<Json<Identity>, ApiError> {
    Ok(Json(s.app.identity().await?))
}

struct ApiError(BrokerError);

impl From<BrokerError> for ApiError {
    fn from(e: BrokerError) -> Self {
        Self(e)
    }
}

impl IntoResponse for ApiError {
    fn into_response(self) -> Response {
        let status = match self.0 {
            BrokerError::NotInstalled(_)
            | BrokerError::NoInstallations
            | BrokerError::RepoNotAccessible(..) => StatusCode::NOT_FOUND,
            BrokerError::Ambiguous(_) | BrokerError::BadRequest(_) => StatusCode::BAD_REQUEST,
            BrokerError::Upstream(_) => StatusCode::BAD_GATEWAY,
            BrokerError::NoPermissions(_) => StatusCode::FORBIDDEN,
        };
        if status == StatusCode::BAD_GATEWAY {
            tracing::warn!("{}", self.0);
        }
        (
            status,
            Json(serde_json::json!({"error": self.0.to_string()})),
        )
            .into_response()
    }
}

async fn require_token(State(s): State<Arc<AppState>>, mut req: Request, next: Next) -> Response {
    let given = req
        .headers()
        .get(header::AUTHORIZATION)
        .and_then(|v| v.to_str().ok())
        .map(str::to_owned);
    match s.auth.authenticate(given.as_deref()).await {
        Ok(caller) => {
            req.extensions_mut().insert(caller);
            next.run(req).await
        }
        Err(AuthError::Unauthorized) => StatusCode::UNAUTHORIZED.into_response(),
        Err(e @ AuthError::Unavailable(_)) => {
            tracing::warn!(error = %e, "token verification unavailable");
            StatusCode::SERVICE_UNAVAILABLE.into_response()
        }
    }
}
