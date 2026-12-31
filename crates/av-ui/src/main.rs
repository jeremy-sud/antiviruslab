//! `av-ui` binary: launches the lightweight local Aegis Antivirus UI with automatic protection.

use std::net::SocketAddr;
use std::path::PathBuf;
use std::process::ExitCode;

use av_ui::{
    DEFAULT_UI_BIND_ADDR, DEFAULT_UI_CACHE_CAPACITY, DEFAULT_UI_MAX_FILE_SIZE,
    DEFAULT_WATCH_POLL_INTERVAL_MS, UiConfig, UiServer, discover_default_watch_dirs,
};
use clap::Parser;
use tokio::sync::watch;
use tracing::{error, info};
use tracing_subscriber::EnvFilter;

/// Command-line options for the Aegis Local Antivirus Interface (`av-ui`).
#[derive(Debug, Parser)]
#[command(
    name = "av-ui",
    version,
    about = "Aegis Antivirus — interfaz sencilla, ligera y automática"
)]
struct UiArgs {
    /// Local address and port to bind (defaults to loopback `127.0.0.1:8787`).
    #[arg(long, env = "AEGIS_UI_BIND", default_value = DEFAULT_UI_BIND_ADDR)]
    bind: SocketAddr,

    /// Explicitly allow binding to a non-loopback network interface.
    #[arg(long, default_value_t = false)]
    allow_remote: bool,

    /// Directory containing `.yar`/`.yara` YARA-X signature files.
    #[arg(long, env = "AEGIS_RULES_DIR", default_value = "rules")]
    rules: PathBuf,

    /// Directory hosting the encrypted quarantine vault and SQLite WAL catalog.
    #[arg(long, env = "AEGIS_QUARANTINE_DIR", default_value = "quarantine")]
    quarantine_dir: PathBuf,

    /// Directories to protect automatically in real time (auto-detects Downloads/Desktop if omitted).
    #[arg(long = "watch")]
    watch_dirs: Vec<PathBuf>,

    /// Enable automatic real-time protection on startup.
    #[arg(long, default_value_t = true, action = clap::ArgAction::Set)]
    auto_protect: bool,

    /// Automatically isolate detected threats into quarantine.
    #[arg(long, default_value_t = true, action = clap::ArgAction::Set)]
    auto_quarantine: bool,

    /// Polling fallback interval in milliseconds when `fanotify` is unavailable.
    #[arg(long, default_value_t = DEFAULT_WATCH_POLL_INTERVAL_MS)]
    poll_interval_ms: u64,

    /// Maximum single file size scanned in bytes (default: 32 MiB for low RAM usage).
    #[arg(long, default_value_t = DEFAULT_UI_MAX_FILE_SIZE)]
    max_file_size: u64,

    /// Maximum entries held in the in-memory LRU verdict cache (default: 512).
    #[arg(long, default_value_t = DEFAULT_UI_CACHE_CAPACITY)]
    verdict_cache_capacity: usize,
}

#[tokio::main]
async fn main() -> ExitCode {
    let args = UiArgs::parse();

    let filter = EnvFilter::try_from_default_env().unwrap_or_else(|_| EnvFilter::new("info"));
    tracing_subscriber::fmt()
        .json()
        .with_writer(std::io::stderr)
        .with_env_filter(filter)
        .init();

    let watch_dirs = if args.watch_dirs.is_empty() {
        discover_default_watch_dirs()
    } else {
        args.watch_dirs
    };

    let config = UiConfig {
        bind_addr: args.bind,
        allow_remote: args.allow_remote,
        rules_dir: args.rules,
        quarantine_dir: args.quarantine_dir,
        max_file_size: args.max_file_size,
        verdict_cache_capacity: args.verdict_cache_capacity,
        watch_dirs,
        auto_protect: args.auto_protect,
        auto_quarantine: args.auto_quarantine,
        poll_interval_ms: args.poll_interval_ms,
    };

    let (shutdown_tx, shutdown_rx) = watch::channel(false);
    let running = match UiServer::start(config, shutdown_rx).await {
        Ok(srv) => srv,
        Err(err) => {
            error!(error = %err, "failed to start Aegis UI server");
            eprintln!("Error: {err}");
            return ExitCode::FAILURE;
        }
    };

    println!("Aegis Antivirus activo en http://{}", running.addr);
    println!("Protección automática en segundo plano lista. Presiona Ctrl+C para detener.");

    spawn_shutdown_handler(shutdown_tx);
    if let Err(err) = running.handle.await {
        error!(error = %err, "UI server task join error");
        return ExitCode::FAILURE;
    }

    info!("Aegis UI stopped cleanly");
    ExitCode::SUCCESS
}

#[cfg(unix)]
fn spawn_shutdown_handler(shutdown_tx: watch::Sender<bool>) {
    use tokio::signal::unix::{SignalKind, signal};

    tokio::spawn(async move {
        let mut sigterm = signal(SignalKind::terminate()).ok();
        tokio::select! {
            _ = tokio::signal::ctrl_c() => {
                info!("SIGINT received; shutting down Aegis UI server");
            }
            _ = async {
                if let Some(ref mut term) = sigterm {
                    term.recv().await;
                } else {
                    std::future::pending::<()>().await;
                }
            } => {
                info!("SIGTERM received; shutting down Aegis UI server");
            }
        }
        let _ = shutdown_tx.send(true);
    });
}

#[cfg(not(unix))]
fn spawn_shutdown_handler(shutdown_tx: watch::Sender<bool>) {
    tokio::spawn(async move {
        if tokio::signal::ctrl_c().await.is_ok() {
            info!("SIGINT received; shutting down Aegis UI server");
            let _ = shutdown_tx.send(true);
        }
    });
}
