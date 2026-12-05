//! HTTP API for pods. Every `/v1` route needs the bearer token.
//!
//! | endpoint | reply |
//! |---|---|
//! | `GET /v1/github/token?owner=<login>` | [`Token`] for that account's installation |
//! | `GET /v1/github/identity` | [`Identity`]: the bot's git name and email |

use std::sync::Arc;

use axum::extract::{Query, Request, State};
use axum::http::{StatusCode, header};
use axum::middleware::{self, Next};
use axum::response::{IntoResponse, Response};
use axum::routing::get;
use axum::{Json, Router};
use serde::Deserialize;

use crate::github::{App, BrokerError, Identity, Token};

pub struct AppState {
    pub app: App,
    pub token: String,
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
}

async fn token(
    State(s): State<Arc<AppState>>,
    Query(q): Query<TokenQuery>,
) -> Result<Json<Token>, ApiError> {
    Ok(Json(s.app.token(q.owner.as_deref()).await?))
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
            BrokerError::NotInstalled(_) | BrokerError::NoInstallations => StatusCode::NOT_FOUND,
            BrokerError::Ambiguous(_) => StatusCode::BAD_REQUEST,
            BrokerError::Upstream(_) => StatusCode::BAD_GATEWAY,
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

async fn require_token(
    State(s): State<Arc<AppState>>,
    req: Request,
    next: Next,
) -> Result<Response, StatusCode> {
    let given = req
        .headers()
        .get(header::AUTHORIZATION)
        .and_then(|v| v.to_str().ok())
        .and_then(|v| v.strip_prefix("Bearer "));
    match given {
        Some(t) if constant_time_eq(t.as_bytes(), s.token.as_bytes()) => Ok(next.run(req).await),
        _ => Err(StatusCode::UNAUTHORIZED),
    }
}

fn constant_time_eq(a: &[u8], b: &[u8]) -> bool {
    a.len() == b.len() && a.iter().zip(b).fold(0u8, |acc, (x, y)| acc | (x ^ y)) == 0
}
