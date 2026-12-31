//! `av-daemon` binary: runs the asynchronous Aegis EDR background scanning service.
//!
//! Supports TOML configuration (`--config aegis.toml`), CLI overrides, Linux `fanotify`
//! with automatic polling fallback, `SIGHUP` live YARA-X rule hot-reload, and graceful
//! shutdown via `SIGINT`/`SIGTERM`.

use std::path::PathBuf;
use std::process::ExitCode;
use std::sync::Arc;

use av_daemon::{
    DaemonConfig, DaemonService, WindowsServiceSpec, install_windows_service,
    uninstall_windows_service,
};
use av_monitor::{FanotifyMode, MonitorPreference};
use clap::{Parser, ValueEnum};
use tokio::sync::watch;
use tracing::{error, info};
use tracing_subscriber::EnvFilter;

#[derive(Debug, Clone, Copy, ValueEnum)]
enum CliMonitorBackend {
    Auto,
    Fanotify,
    WindowsEtwAmsi,
    Polling,
}

impl From<CliMonitorBackend> for MonitorPreference {
    fn from(value: CliMonitorBackend) -> Self {
        match value {
            CliMonitorBackend::Auto => Self::Auto,
            CliMonitorBackend::Fanotify => Self::Fanotify,
            CliMonitorBackend::WindowsEtwAmsi => Self::WindowsEtwAmsi,
            CliMonitorBackend::Polling => Self::Polling,
        }
    }
}

#[derive(Debug, Clone, Copy, ValueEnum)]
enum CliFanotifyMode {
    Observe,
    Enforce,
}

impl From<CliFanotifyMode> for FanotifyMode {
    fn from(value: CliFanotifyMode) -> Self {
        match value {
            CliFanotifyMode::Observe => Self::Observe,
            CliFanotifyMode::Enforce => Self::Enforce,
        }
    }
}

/// Command-line options for the Aegis EDR background daemon.
#[derive(Debug, Parser)]
#[command(
    name = "av-daemon",
    version,
    about = "Aegis EDR asynchronous background scanning daemon"
)]
struct DaemonArgs {
    /// Path to TOML configuration file (e.g., `/etc/aegis/aegis.toml`). CLI flags override file values.
    #[arg(long, env = "AEGIS_CONFIG")]
    config: Option<PathBuf>,

    /// Directory containing compiled YARA-X rules (`.yar`/`.yara`).
    #[arg(long)]
    rules: Option<PathBuf>,

    /// Quarantine vault directory for encrypted isolation and SQLite WAL telemetry.
    #[arg(long)]
    quarantine_dir: Option<PathBuf>,

    /// One or more directories or files to monitor continuously.
    #[arg(long = "watch")]
    watch_paths: Vec<PathBuf>,

    /// One or more directory prefixes excluded from scanning.
    #[arg(long = "exclude")]
    exclude_paths: Vec<PathBuf>,

    /// Filesystem monitor backend (`auto`, `fanotify`, or `polling`).
    #[arg(long, value_enum)]
    backend: Option<CliMonitorBackend>,

    /// Linux `fanotify` mode (`observe` or preventive `enforce`).
    #[arg(long, value_enum)]
    fanotify_mode: Option<CliFanotifyMode>,

    /// Filesystem polling interval in milliseconds (used by polling backend).
    #[arg(long)]
    poll_interval_ms: Option<u64>,

    /// Automatically encrypt and isolate files classified as malicious.
    #[arg(long)]
    auto_quarantine: Option<bool>,

    /// Bounded async event queue capacity.
    #[arg(long)]
    queue_capacity: Option<usize>,

    /// Maximum single file size scanned in bytes.
    #[arg(long)]
    max_file_size: Option<u64>,

    /// Maximum entries held in the in-memory LRU verdict cache.
    #[arg(long)]
    verdict_cache_capacity: Option<usize>,

    /// Register `av-daemon` with the Windows Service Control Manager (Windows only).
    #[arg(long, default_value_t = false)]
    install_windows_service: bool,

    /// Unregister `av-daemon` from the Windows Service Control Manager (Windows only).
    #[arg(long, default_value_t = false)]
    uninstall_windows_service: bool,
}

fn resolve_config(args: DaemonArgs) -> Result<DaemonConfig, String> {
    let mut cfg = match args.config {
        Some(ref path) => DaemonConfig::from_toml_file(path).map_err(|e| e.to_string())?,
        None => DaemonConfig::default(),
    };

    if let Some(rules) = args.rules {
        cfg.rules_dir = rules;
    }
    if let Some(qdir) = args.quarantine_dir {
        cfg.quarantine_dir = qdir;
    }
    if !args.watch_paths.is_empty() {
        cfg.watch_paths = args.watch_paths;
    }
    if !args.exclude_paths.is_empty() {
        cfg.exclude_paths.extend(args.exclude_paths);
    }
    if let Some(backend) = args.backend {
        cfg.monitor_backend = backend.into();
    }
    if let Some(mode) = args.fanotify_mode {
        cfg.fanotify_mode = mode.into();
    }
    if let Some(poll_ms) = args.poll_interval_ms {
        cfg.poll_interval_ms = poll_ms;
    }
    if let Some(auto_q) = args.auto_quarantine {
        cfg.auto_quarantine = auto_q;
    }
    if let Some(qcap) = args.queue_capacity {
        cfg.queue_capacity = qcap;
    }
    if let Some(max_sz) = args.max_file_size {
        cfg.max_file_size = max_sz;
    }
    if let Some(cache_cap) = args.verdict_cache_capacity {
        cfg.verdict_cache_capacity = cache_cap;
    }

    cfg.validate().map_err(|e| e.to_string())?;
    Ok(cfg)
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

    if args.install_windows_service || args.uninstall_windows_service {
        let mut spec = WindowsServiceSpec::default();
        if let Ok(exe) = std::env::current_exe() {
            spec.binary_path = exe;
        }
        if let Some(ref cfg_path) = args.config {
            spec.config_path = cfg_path.clone();
        }
        let op_res = if args.install_windows_service {
            install_windows_service(&spec)
        } else {
            uninstall_windows_service(&spec)
        };
        return match op_res {
            Ok(()) => {
                info!(service = %spec.service_name, "Windows SCM operation completed");
                ExitCode::SUCCESS
            }
            Err(err) => {
                error!(error = %err, "Windows SCM operation failed");
                ExitCode::FAILURE
            }
        };
    }

    let config = match resolve_config(args) {
        Ok(cfg) => cfg,
        Err(err) => {
            error!(error = %err, "invalid daemon configuration");
            return ExitCode::FAILURE;
        }
    };

    if let Ok(config_json) = serde_json::to_string(&config) {
        info!(config = %config_json, "starting Aegis EDR daemon");
    }

    let service = match DaemonService::new(config) {
        Ok(svc) => Arc::new(svc),
        Err(err) => {
            error!(error = %err, "failed to initialize Aegis daemon");
            return ExitCode::FAILURE;
        }
    };

    let (shutdown_tx, shutdown_rx) = watch::channel(false);
    spawn_signal_handlers(Arc::clone(&service), shutdown_tx);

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

#[cfg(unix)]
fn spawn_signal_handlers(service: Arc<DaemonService>, shutdown_tx: watch::Sender<bool>) {
    use tokio::signal::unix::{SignalKind, signal};

    // SIGHUP -> hot-reload YARA-X rules and invalidate verdict cache without stopping daemon.
    let reload_service = Arc::clone(&service);
    tokio::spawn(async move {
        let Ok(mut sighup) = signal(SignalKind::hangup()) else {
            return;
        };
        while sighup.recv().await.is_some() {
            info!("SIGHUP received; hot-reloading YARA-X rules");
            let svc = Arc::clone(&reload_service);
            let res = tokio::task::spawn_blocking(move || svc.reload_rules()).await;
            match res {
                Ok(Ok(count)) => info!(rules_loaded = count, "SIGHUP rule reload succeeded"),
                Ok(Err(err)) => {
                    error!(error = %err, "SIGHUP rule reload failed; keeping previous rules")
                }
                Err(err) => error!(error = %err, "SIGHUP reload worker join failure"),
            }
        }
    });

    // SIGINT / SIGTERM -> graceful shutdown.
    tokio::spawn(async move {
        let mut sigterm = signal(SignalKind::terminate()).ok();
        tokio::select! {
            _ = tokio::signal::ctrl_c() => {
                info!("SIGINT received; initiating graceful daemon shutdown");
            }
            _ = async {
                if let Some(ref mut term) = sigterm {
                    term.recv().await;
                } else {
                    std::future::pending::<()>().await;
                }
            } => {
                info!("SIGTERM received; initiating graceful daemon shutdown");
            }
        }
        let _ = shutdown_tx.send(true);
    });
}

#[cfg(not(unix))]
fn spawn_signal_handlers(_service: Arc<DaemonService>, shutdown_tx: watch::Sender<bool>) {
    tokio::spawn(async move {
        if tokio::signal::ctrl_c().await.is_ok() {
            info!("SIGINT received; initiating graceful daemon shutdown");
            let _ = shutdown_tx.send(true);
        }
    });
}
