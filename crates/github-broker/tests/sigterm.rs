//! The broker is PID 1 in its pod: SIGTERM must stop it at once, not after
//! the grace period.

#![cfg(unix)]

use std::io::{BufRead, BufReader};
use std::process::{Command, Stdio};
use std::time::{Duration, Instant};

#[test]
fn sigterm_stops_the_broker_promptly() {
    let key = concat!(env!("CARGO_MANIFEST_DIR"), "/tests/test-app-key.pem");
    let mut child = Command::new(env!("CARGO_BIN_EXE_cluster-github-broker"))
        .args([
            "--listen",
            "127.0.0.1:0",
            "--auth",
            "shared",
            "--app-id",
            "1",
        ])
        .arg("--private-key-file")
        .arg(key)
        .env("GITHUB_BROKER_TOKEN", "t")
        .env("RUST_LOG", "info")
        .env("NO_COLOR", "1")
        .stdout(Stdio::piped())
        .stderr(Stdio::null())
        .spawn()
        .unwrap();
    // Wait until it is serving.
    let mut out = BufReader::new(child.stdout.take().unwrap());
    let mut line = String::new();
    loop {
        line.clear();
        assert!(out.read_line(&mut line).unwrap() > 0, "broker exited early");
        if line.contains("listening") {
            break;
        }
    }

    let t0 = Instant::now();
    let killed = Command::new("kill")
        .args(["-TERM", &child.id().to_string()])
        .status()
        .unwrap();
    assert!(killed.success());
    loop {
        if let Some(status) = child.try_wait().unwrap() {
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
