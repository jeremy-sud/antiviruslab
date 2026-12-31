//! `av-daemon` binary: runs the asynchronous Aegis EDR background scanning service.

use std::path::PathBuf;
use std::process::ExitCode;

use av_daemon::{DaemonConfig, DaemonService};
use clap::Parser;
use tokio::sync::watch;
use tracing::{error, info};
use tracing_subscriber::EnvFilter;

/// Command-line options for the Aegis EDR background daemon.
#[derive(Debug, Parser)]
#[command(
    name = "av-daemon",
    version,
    about = "Aegis EDR asynchronous background scanning daemon"
)]
struct DaemonArgs {
    /// Directory containing compiled YARA-X rules (`.yar`/`.yara`).
    #[arg(long, default_value = "rules")]
    rules: PathBuf,

    /// Quarantine vault directory for encrypted isolation and SQLite WAL telemetry.
    #[arg(long, default_value = "quarantine")]
    quarantine_dir: PathBuf,

    /// One or more directories or files to monitor continuously.
    #[arg(long = "watch", required = true)]
    watch_paths: Vec<PathBuf>,

    /// Filesystem polling interval in milliseconds.
    #[arg(long, default_value_t = 500)]
    poll_interval_ms: u64,

    /// Automatically encrypt and isolate files classified as malicious.
    #[arg(long, default_value_t = false)]
    auto_quarantine: bool,

    /// Bounded async event queue capacity.
    #[arg(long, default_value_t = 256)]
    queue_capacity: usize,

    /// Maximum single file size scanned in bytes (default: 100 MiB).
    #[arg(long, default_value_t = av_core::pipeline::DEFAULT_MAX_FILE_SIZE)]
    max_file_size: u64,
}

#[tokio::main]
async fn main() -> ExitCode {
    let args = DaemonArgs::parse();

    let filter = EnvFilter::try_from_default_env().unwrap_or_else(|_| EnvFilter::new("info"));
    tracing_subscriber::fmt()
        .json()
        .with_env_filter(filter)
        .with_target(true)
        .init();

    let config = DaemonConfig {
        rules_dir: args.rules,
        quarantine_dir: args.quarantine_dir,
        watch_paths: args.watch_paths,
        poll_interval_ms: args.poll_interval_ms,
        auto_quarantine: args.auto_quarantine,
        queue_capacity: args.queue_capacity,
        max_file_size: args.max_file_size,
    };

    if let Ok(config_json) = serde_json::to_string(&config) {
        info!(config = %config_json, "starting Aegis EDR daemon");
    }

    let service = match DaemonService::new(config) {
        Ok(svc) => svc,
        Err(err) => {
            error!(error = %err, "failed to initialize Aegis daemon");
            return ExitCode::FAILURE;
        }
    };

    let (shutdown_tx, shutdown_rx) = watch::channel(false);
    tokio::spawn(async move {
        if tokio::signal::ctrl_c().await.is_ok() {
            info!("SIGINT received; initiating graceful daemon shutdown");
            let _ = shutdown_tx.send(true);
        }
    });

    match service.run(shutdown_rx, None).await {
        Ok(()) => {
            info!("Aegis EDR daemon exited cleanly");
            ExitCode::SUCCESS
        }
        Err(err) => {
            error!(error = %err, "Aegis EDR daemon terminated with error");
            ExitCode::FAILURE
        }
    }
}
