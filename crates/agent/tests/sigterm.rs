//! `cswap-agent daemon` is PID 1 in its sidecar: SIGTERM must stop it at
//! once, even while it is retrying an unreachable controller.

#![cfg(unix)]

use std::process::{Command, Stdio};
use std::time::{Duration, Instant};

#[test]
fn sigterm_stops_the_daemon_promptly() {
    let home = tempfile::tempdir().unwrap();
    let mut child = Command::new(env!("CARGO_BIN_EXE_cswap-agent"))
        // Nothing listens on port 9: the daemon sits in its retry loop.
        .args([
            "--url",
            "http://127.0.0.1:9",
            "--pod",
            "p-0",
            "--token",
            "t",
            "daemon",
        ])
        .env("HOME", home.path())
        .env("CLAUDE_CONFIG_DIR", home.path())
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .spawn()
        .unwrap();
    std::thread::sleep(Duration::from_millis(500));
    assert!(child.try_wait().unwrap().is_none(), "daemon exited early");

    let t0 = Instant::now();
    let killed = Command::new("kill")
        .args(["-TERM", &child.id().to_string()])
        .status()
        .unwrap();
    assert!(killed.success());
    loop {
        if let Some(status) = child.try_wait().unwrap() {
            // A clean exit, not death by signal.
            assert!(status.success(), "exit status {status}");
            break;
        }
        if t0.elapsed() > Duration::from_secs(5) {
            let _ = child.kill();
            panic!("still running 5 s after SIGTERM");
        }
        std::thread::sleep(Duration::from_millis(20));
    }
}
