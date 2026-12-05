//! HTTP client for the controller, and a minimal Server-Sent Events parser.

use std::path::PathBuf;

use anyhow::{Context, Result, bail};
use cluster_swap_proto::{
    ClusterStatus, ErrorBody, LeaseResponse, RotateRequest, SyncTokenRequest, SyncTokenResponse,
    UseRequest,
};
use reqwest::{RequestBuilder, Response};
use serde::de::DeserializeOwned;

/// Where the bearer token comes from.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Token {
    None,
    /// A literal token (`CLUSTER_SWAP_TOKEN`): the operator's, or tests.
    Literal(String),
    /// A file re-read on every request (`CLUSTER_SWAP_TOKEN_FILE`): the pod's
    /// projected ServiceAccount token, which the kubelet rotates.
    File(PathBuf),
}

impl Token {
    /// The file wins over the literal, so a pod never falls back to a shared
    /// token while its projected one is configured.
    pub fn from_options(file: Option<PathBuf>, literal: Option<String>) -> Token {
        match (file, literal) {
            (Some(f), _) if !f.as_os_str().is_empty() => Token::File(f),
            (_, Some(t)) if !t.is_empty() => Token::Literal(t),
            _ => Token::None,
        }
    }

    fn current(&self) -> Result<Option<String>> {
        Ok(match self {
            Token::None => None,
            Token::Literal(t) => Some(t.clone()),
            Token::File(f) => {
                let t = std::fs::read_to_string(f)
                    .with_context(|| format!("reading the token file {}", f.display()))?;
                let t = t.trim();
                if t.is_empty() {
                    bail!("the token file {} is empty", f.display());
                }
                Some(t.to_owned())
            }
        })
    }
}

#[derive(Clone)]
pub struct Client {
    base: String,
    token: Token,
    http: reqwest::Client,
}

impl Client {
    pub fn new(base: &str, token: Token) -> Result<Self> {
        let http = reqwest::Client::builder()
            .connect_timeout(std::time::Duration::from_secs(5))
            // A half-open connection (the controller's node gone) is noticed
            // by the kernel; the daemon's idle timeout catches the rest.
            .tcp_keepalive(std::time::Duration::from_secs(30))
            .user_agent(concat!("cswap-agent/", env!("CARGO_PKG_VERSION")))
            .build()?;
        Ok(Client {
            base: base.trim_end_matches('/').to_owned(),
            token,
            http,
        })
    }

    fn auth(&self, rb: RequestBuilder) -> Result<RequestBuilder> {
        Ok(match self.token.current()? {
            Some(t) => rb.bearer_auth(t),
            None => rb,
        })
    }

    async fn json<T: DeserializeOwned>(resp: Response) -> Result<T> {
        let status = resp.status();
        if !status.is_success() {
            let text = resp.text().await.unwrap_or_default();
            let msg = serde_json::from_str::<ErrorBody>(&text).map_or(text, |e| e.error);
            bail!("controller answered {status}: {msg}");
        }
        resp.json().await.context("decoding controller reply")
    }

    /// Open the lease stream; the caller reads `bytes_stream()`.
    pub async fn stream(&self, pod: &str) -> Result<Response> {
        let resp = self
            .auth(
                self.http
                    .get(format!("{}/v1/stream", self.base))
                    .query(&[("pod", pod)]),
            )?
            .header("accept", "text/event-stream")
            .send()
            .await
            .context("connecting to the controller")?;
        if !resp.status().is_success() {
            let status = resp.status();
            let text = resp.text().await.unwrap_or_default();
            bail!("controller answered {status}: {text}");
        }
        Ok(resp)
    }

    pub async fn status(&self) -> Result<ClusterStatus> {
        let rb = self.auth(self.http.get(format!("{}/v1/status", self.base)))?;
        Self::json(
            rb.timeout(std::time::Duration::from_secs(15))
                .send()
                .await?,
        )
        .await
    }

    pub async fn rotate(&self, pod: &str, req: &RotateRequest) -> Result<LeaseResponse> {
        let rb = self.auth(
            self.http
                .post(format!("{}/v1/pods/{pod}/rotate", self.base)),
        )?;
        Self::json(rb.json(req).send().await?).await
    }

    pub async fn use_slot(&self, pod: &str, slot: &str) -> Result<LeaseResponse> {
        let rb = self.auth(self.http.post(format!("{}/v1/pods/{pod}/use", self.base)))?;
        Self::json(
            rb.json(&UseRequest {
                slot_name: slot.to_owned(),
            })
            .send()
            .await?,
        )
        .await
    }

    pub async fn sync_token(
        &self,
        uuid: &str,
        credentials_json: String,
    ) -> Result<SyncTokenResponse> {
        let rb = self.auth(
            self.http
                .post(format!("{}/v1/accounts/{uuid}/sync-token", self.base)),
        )?;
        Self::json(
            rb.json(&SyncTokenRequest { credentials_json })
                .send()
                .await?,
        )
        .await
    }
}

/// One parsed SSE event.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SseEvent {
    pub event: String,
    pub data: String,
}

/// Incremental SSE parser: feed bytes, take complete events. Handles `\n`
/// and `\r\n`, multi-line `data:`, and ignores comments (keep-alives).
#[derive(Debug, Default)]
pub struct SseParser {
    buf: String,
}

impl SseParser {
    pub fn feed(&mut self, bytes: &[u8]) -> Vec<SseEvent> {
        self.buf.push_str(&String::from_utf8_lossy(bytes));
        if self.buf.contains('\r') {
            self.buf = self.buf.replace("\r\n", "\n");
        }
        let mut out = Vec::new();
        while let Some(end) = self.buf.find("\n\n") {
            let block: String = self.buf.drain(..end + 2).collect();
            let mut event = String::from("message");
            let mut data: Vec<&str> = Vec::new();
            for line in block.lines() {
                if line.starts_with(':') {
                    continue;
                }
                let (field, value) = line.split_once(':').unwrap_or((line, ""));
                let value = value.strip_prefix(' ').unwrap_or(value);
                match field {
                    "event" => event = value.to_owned(),
                    "data" => data.push(value),
                    _ => {}
                }
            }
            if !data.is_empty() {
                out.push(SseEvent {
                    event,
                    data: data.join("\n"),
                });
            }
        }
        out
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn token_file_is_reread_and_wins_over_the_literal() {
        let dir = tempfile::tempdir().unwrap();
        let f = dir.path().join("token");
        std::fs::write(&f, "first\n").unwrap();
        let t = Token::from_options(Some(f.clone()), Some("shared".into()));
        assert_eq!(t.current().unwrap().as_deref(), Some("first"));
        std::fs::write(&f, "rotated").unwrap();
        assert_eq!(t.current().unwrap().as_deref(), Some("rotated"));
        std::fs::write(&f, "").unwrap();
        assert!(t.current().is_err());
        assert_eq!(
            Token::from_options(None, Some("shared".into())),
            Token::Literal("shared".into())
        );
        assert_eq!(Token::from_options(None, None), Token::None);
    }

    #[test]
    fn parses_split_chunks_comments_and_crlf() {
        let mut p = SseParser::default();
        assert!(p.feed(b"event: lease\r\ndata: {\"a\"").is_empty());
        let evs = p.feed(b":1}\r\n\r\n: keep-alive\n\ndata: x\ndata: y\n\n");
        assert_eq!(
            evs,
            vec![
                SseEvent {
                    event: "lease".into(),
                    data: "{\"a\":1}".into()
                },
                SseEvent {
                    event: "message".into(),
                    data: "x\ny".into()
                },
            ]
        );
    }
}
