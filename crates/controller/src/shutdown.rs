//! Stopping on SIGTERM (what Kubernetes sends) as well as Ctrl-C, and
//! serving with a drain that cannot outlast the pod's grace period.

use std::future::Future;
use std::time::Duration;

/// How long open connections get to finish after the signal. The lease
/// streams (SSE) never finish on their own; agents reconnect to the new
/// controller.
pub const DRAIN: Duration = Duration::from_secs(5);

/// Resolves on the first SIGTERM or Ctrl-C.
pub async fn signal() {
    #[cfg(unix)]
    {
        use tokio::signal::unix::{SignalKind, signal};
        match signal(SignalKind::terminate()) {
            Ok(mut term) => {
                tokio::select! {
                    _ = tokio::signal::ctrl_c() => {}
                    _ = term.recv() => {}
                }
            }
            Err(e) => {
                tracing::warn!(error = %e, "no SIGTERM handler; stopping on Ctrl-C only");
                let _ = tokio::signal::ctrl_c().await;
            }
        }
    }
    #[cfg(not(unix))]
    let _ = tokio::signal::ctrl_c().await;
    tracing::info!("shutting down");
}

/// Serves `app` until `stop` resolves, then lets open connections finish
/// for at most `drain` before returning anyway.
pub async fn serve(
    listener: tokio::net::TcpListener,
    app: axum::Router,
    stop: impl Future<Output = ()> + Send + 'static,
    drain: Duration,
) -> std::io::Result<()> {
    let (tx, mut stopped) = tokio::sync::watch::channel(false);
    let server = axum::serve(listener, app).with_graceful_shutdown(async move {
        stop.await;
        let _ = tx.send(true);
    });
    let deadline = async move {
        if stopped.wait_for(|s| *s).await.is_err() {
            std::future::pending::<()>().await;
        }
        tokio::time::sleep(drain).await;
    };
    tokio::select! {
        r = server => r,
        () = deadline => {
            tracing::warn!(?drain, "connections still open after the drain; exiting");
            Ok(())
        }
    }
}

#[cfg(test)]
mod tests {
    use std::time::Instant;

    use axum::body::Body;
    use axum::routing::get;
    use futures::StreamExt;
    use tokio::io::{AsyncReadExt, AsyncWriteExt};

    use super::*;

    /// A body that never ends, like a lease stream.
    async fn forever() -> Body {
        Body::from_stream(
            futures::stream::once(async { Ok::<_, std::io::Error>("hello\n") })
                .chain(futures::stream::pending()),
        )
    }

    #[tokio::test]
    async fn an_endless_stream_cannot_hold_shutdown_past_the_drain() {
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let (stop_tx, stop_rx) = tokio::sync::oneshot::channel::<()>();
        let app = axum::Router::new().route("/stream", get(forever));
        let task = tokio::spawn(serve(
            listener,
            app,
            async {
                let _ = stop_rx.await;
            },
            Duration::from_millis(300),
        ));

        // Hold a stream open.
        let mut conn = tokio::net::TcpStream::connect(addr).await.unwrap();
        conn.write_all(b"GET /stream HTTP/1.1\r\nhost: x\r\n\r\n")
            .await
            .unwrap();
        let mut got = Vec::new();
        while !String::from_utf8_lossy(&got).contains("hello") {
            let mut buf = [0u8; 512];
            let n = conn.read(&mut buf).await.unwrap();
            assert!(n > 0, "stream closed early");
            got.extend_from_slice(&buf[..n]);
        }

        let t0 = Instant::now();
        stop_tx.send(()).unwrap();
        tokio::time::timeout(Duration::from_secs(5), task)
            .await
            .expect("serve returned")
            .unwrap()
            .unwrap();
        let took = t0.elapsed();
        assert!(took >= Duration::from_millis(250), "drained for {took:?}");
        assert!(took < Duration::from_secs(2), "drained for {took:?}");
    }

    #[tokio::test]
    async fn without_open_connections_shutdown_is_immediate() {
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let t0 = Instant::now();
        serve(
            listener,
            axum::Router::new(),
            async {},
            Duration::from_secs(30),
        )
        .await
        .unwrap();
        assert!(t0.elapsed() < Duration::from_secs(2));
    }
}
