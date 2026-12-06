//! Stopping on SIGTERM (what Kubernetes sends) as well as Ctrl-C, and
//! serving with a drain that cannot outlast the pod's grace period. The
//! same as the controller's (tested there).

use std::future::Future;
use std::time::Duration;

/// How long open requests get to finish after the signal (a token mint is
/// one GitHub round trip).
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
