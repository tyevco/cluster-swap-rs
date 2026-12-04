//! cswap-agent: runs in each worker pod. The daemon installs the account the
//! controller leases to the pod into Claude Code's files; the same binary is
//! the `cswap` CLI (`status`, `next`, `use`, `report-limit`,
//! `export-k8s-secret`).

pub mod cli;
pub mod client;
pub mod daemon;
pub mod export;
pub mod writer;

/// Shared entry point of the `cswap` and `cswap-agent` binaries.
pub fn main() -> std::process::ExitCode {
    use clap::Parser;
    tracing_subscriber::fmt()
        .with_env_filter(
            tracing_subscriber::EnvFilter::try_from_default_env().unwrap_or_else(|_| "info".into()),
        )
        .with_writer(std::io::stderr)
        .init();
    let cli = cli::Cli::parse();
    let rt = tokio::runtime::Runtime::new().expect("tokio runtime");
    match rt.block_on(cli::run(cli)) {
        Ok(()) => std::process::ExitCode::SUCCESS,
        Err(e) => {
            eprintln!("error: {e:#}");
            std::process::ExitCode::FAILURE
        }
    }
}
