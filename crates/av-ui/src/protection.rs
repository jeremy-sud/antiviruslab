//! Background real-time automatic protection controller for `av-ui`.
//!
//! Uses `av-monitor` (`fanotify` on Linux with automatic unprivileged fallback to
//! low-CPU `PollingFileMonitor`) so the user is actively protected out of the box,
//! with live pause/resume, automatic quarantine of threats, and periodic SQLite
//! history compaction to keep disk usage tiny.

use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use av_core::Verdict;
use av_monitor::{
    FanotifyMode, MonitorBackendKind, MonitorEventKind, MonitorPreference, WatchConfig,
    select_monitor,
};
use chrono::{DateTime, Utc};
use serde::{Deserialize, Serialize};
use tokio::sync::{mpsc, watch};
use tokio::task::JoinHandle;
use tracing::{debug, info, warn};

use crate::desktop::send_desktop_notification;
use crate::error::{UiError, UiResult};
use crate::state::UiState;

/// Default low-CPU polling interval when falling back from `fanotify` (2.5 seconds).
pub const DEFAULT_WATCH_POLL_INTERVAL_MS: u64 = 2500;

/// Automatic retention cap for scan telemetry rows during background maintenance.
const AUTO_KEEP_TELEMETRY: usize = 200;

/// Automatic retention cap for EDR alert rows during background maintenance.
const AUTO_KEEP_ALERTS: usize = 100;

/// Number of automatically checked files between lightweight background WAL compactions.
const AUTO_COMPACT_EVERY_EVENTS: u64 = 50;

/// User-facing live status of automatic background protection.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ProtectionStatus {
    /// Whether real-time automatic protection is turned on.
    pub enabled: bool,
    /// Whether detected malicious files are isolated into quarantine automatically.
    pub auto_quarantine: bool,
    /// Active watcher backend (`"fanotify"`, `"polling"`, `"paused"`, or `"idle"`).
    pub backend: String,
    /// Folders currently monitored in real time.
    pub watched_dirs: Vec<String>,
    /// Total files automatically checked since startup.
    pub files_checked_auto: u64,
    /// Total malicious files automatically isolated since startup.
    pub threats_blocked_auto: u64,
    /// RFC 3339 UTC timestamp of the most recent automatic or quick check.
    pub last_check_at: Option<String>,
    /// Friendly Spanish summary of the most recent protection action.
    pub last_event_summary: Option<String>,
    /// Optional RFC 3339 UTC timestamp when a temporary pause will auto-resume protection.
    pub paused_until: Option<String>,
}

/// Manages the lifecycle of the live `av-monitor` background protection loop.
pub struct ProtectionController {
    inner: Mutex<ProtectionInner>,
}

struct ProtectionInner {
    enabled: bool,
    auto_quarantine: bool,
    poll_interval_ms: u64,
    watched_dirs: Vec<PathBuf>,
    backend: String,
    files_checked_auto: u64,
    threats_blocked_auto: u64,
    last_check_at: Option<String>,
    last_event_summary: Option<String>,
    paused_until: Option<DateTime<Utc>>,
    active_stop: Option<watch::Sender<bool>>,
    active_task: Option<JoinHandle<()>>,
}

impl ProtectionController {
    /// Creates a new [`ProtectionController`] initialized with the configured settings.
    ///
    /// Complexity: $O(|watched\_dirs|)$ space.
    pub fn new(
        enabled: bool,
        auto_quarantine: bool,
        poll_interval_ms: u64,
        watched_dirs: Vec<PathBuf>,
    ) -> Self {
        let initial_backend = if !enabled {
            "paused".to_string()
        } else if watched_dirs.is_empty() {
            "idle".to_string()
        } else {
            "starting".to_string()
        };

        Self {
            inner: Mutex::new(ProtectionInner {
                enabled,
                auto_quarantine,
                poll_interval_ms: poll_interval_ms.max(100),
                watched_dirs,
                backend: initial_backend,
                files_checked_auto: 0,
                threats_blocked_auto: 0,
                last_check_at: None,
                last_event_summary: None,
                paused_until: None,
                active_stop: None,
                active_task: None,
            }),
        }
    }

    /// Returns a snapshot of the current [`ProtectionStatus`].
    ///
    /// Complexity: $O(|watched\_dirs|)$ time and space.
    pub fn status(&self) -> UiResult<ProtectionStatus> {
        let guard = self.inner.lock().map_err(|_| UiError::LockPoisoned)?;
        Ok(snapshot_locked(&guard))
    }

    /// Returns the list of currently configured watched directories.
    ///
    /// Complexity: $O(|watched\_dirs|)$ clone.
    pub fn watched_dirs(&self) -> UiResult<Vec<PathBuf>> {
        let guard = self.inner.lock().map_err(|_| UiError::LockPoisoned)?;
        Ok(guard.watched_dirs.clone())
    }

    /// Returns whether automatic quarantine is currently enabled.
    ///
    /// Complexity: $O(1)$ time and space.
    pub fn auto_quarantine_enabled(&self) -> UiResult<bool> {
        let guard = self.inner.lock().map_err(|_| UiError::LockPoisoned)?;
        Ok(guard.auto_quarantine)
    }

    /// Records a manual or quick scan check timestamp and optional user-friendly summary.
    ///
    /// Complexity: $O(1)$ time and space.
    pub fn note_scan_completed(&self, summary_message: Option<String>) {
        if let Ok(mut guard) = self.inner.lock() {
            guard.last_check_at = Some(Utc::now().to_rfc3339());
            if let Some(msg) = summary_message {
                guard.last_event_summary = Some(msg);
            }
        }
    }

    /// Starts or restarts the background monitor loop to match the active configuration.
    ///
    /// Complexity: $O(|watched\_dirs|)$ setup; actual monitoring runs asynchronously.
    pub fn apply_runtime(&self, state: &Arc<UiState>) -> UiResult<ProtectionStatus> {
        let (enabled, poll_ms, dirs) = {
            let mut guard = self.inner.lock().map_err(|_| UiError::LockPoisoned)?;
            stop_existing_locked(&mut guard);

            if !guard.enabled {
                guard.backend = "paused".to_string();
                return Ok(snapshot_locked(&guard));
            }
            if guard.watched_dirs.is_empty() {
                guard.backend = "idle".to_string();
                return Ok(snapshot_locked(&guard));
            }
            (true, guard.poll_interval_ms, guard.watched_dirs.clone())
        };

        if !enabled {
            return self.status();
        }

        let watch_cfg = WatchConfig {
            roots: dirs.clone(),
            exclude_prefixes: vec![
                state.config().quarantine_dir.clone(),
                state.config().rules_dir.clone(),
            ],
            poll_interval: Duration::from_millis(poll_ms),
            recursive: true,
        };

        let monitor = match select_monitor(
            watch_cfg,
            MonitorPreference::Auto,
            FanotifyMode::Observe,
            None,
        ) {
            Ok(m) => m,
            Err(err) => {
                warn!(error = %err, "failed to initialize automatic protection monitor");
                let mut guard = self.inner.lock().map_err(|_| UiError::LockPoisoned)?;
                guard.backend = "idle".to_string();
                return Ok(snapshot_locked(&guard));
            }
        };

        let backend_label = match monitor.backend_kind() {
            MonitorBackendKind::LinuxFanotify => "fanotify",
            MonitorBackendKind::WindowsEtwAmsi => "etw_amsi",
            MonitorBackendKind::Polling => "polling",
        }
        .to_string();

        let (stop_tx, stop_rx) = watch::channel(false);
        let (ev_tx, mut ev_rx) = mpsc::channel(128);

        let monitor_handle = monitor.start(ev_tx, stop_rx);
        let worker_state = Arc::clone(state);
        let mut worker_stop = stop_tx.subscribe();

        let consumer_handle = tokio::spawn(async move {
            loop {
                tokio::select! {
                    changed = worker_stop.changed() => {
                        if changed.is_err() || *worker_stop.borrow() {
                            break;
                        }
                    }
                    maybe_event = ev_rx.recv() => {
                        let Some(event) = maybe_event else {
                            break;
                        };
                        if !matches!(
                            event.kind,
                            MonitorEventKind::Created | MonitorEventKind::Modified
                        ) {
                            continue;
                        }
                        let st = Arc::clone(&worker_state);
                        let path = event.path;
                        let _ = tokio::task::spawn_blocking(move || {
                            process_realtime_file(&st, &path);
                        })
                        .await;
                    }
                }
            }
            let _ = monitor_handle.await;
            debug!("automatic protection background consumer stopped");
        });

        let mut guard = self.inner.lock().map_err(|_| UiError::LockPoisoned)?;
        guard.backend = backend_label.clone();
        guard.active_stop = Some(stop_tx);
        guard.active_task = Some(consumer_handle);

        info!(
            backend = %backend_label,
            watched_count = dirs.len(),
            "automatic real-time protection active"
        );
        Ok(snapshot_locked(&guard))
    }

    /// Updates `enabled` and/or `auto_quarantine` flags and restarts/pauses the monitor live.
    ///
    /// Complexity: $O(|watched\_dirs|)$ monitor restart when toggling protection state.
    pub fn update_settings(
        &self,
        state: &Arc<UiState>,
        enabled: Option<bool>,
        auto_quarantine: Option<bool>,
    ) -> UiResult<ProtectionStatus> {
        let mut restart_needed = false;
        {
            let mut guard = self.inner.lock().map_err(|_| UiError::LockPoisoned)?;
            if let Some(en) = enabled
                && (guard.enabled != en || guard.paused_until.is_some())
            {
                guard.enabled = en;
                guard.paused_until = None;
                restart_needed = true;
            }
            if let Some(aq) = auto_quarantine {
                guard.auto_quarantine = aq;
            }
            if !restart_needed {
                return Ok(snapshot_locked(&guard));
            }
        }
        self.apply_runtime(state)
    }

    /// Temporarily pauses automatic real-time protection for `minutes` (`1..=240`) and
    /// schedules guaranteed automatic reactivation when the pause window expires.
    ///
    /// Complexity: $O(1)$ time and space.
    pub fn pause_for_minutes(
        &self,
        state: &Arc<UiState>,
        minutes: u64,
    ) -> UiResult<ProtectionStatus> {
        let clamped = minutes.clamp(1, 240);
        let resume_at = Utc::now() + chrono::Duration::minutes(clamped as i64);
        {
            let mut guard = self.inner.lock().map_err(|_| UiError::LockPoisoned)?;
            guard.enabled = false;
            guard.paused_until = Some(resume_at);
        }
        info!(minutes = clamped, resume_at = %resume_at, "real-time protection temporarily paused");
        self.apply_runtime(state)
    }

    /// Re-enables automatic protection immediately if a timed pause window has expired.
    ///
    /// Complexity: $O(1)$ check; restarts monitor only when transitioning from paused to active.
    pub fn check_auto_resume(&self, state: &Arc<UiState>) -> UiResult<bool> {
        let should_resume = {
            let mut guard = self.inner.lock().map_err(|_| UiError::LockPoisoned)?;
            if let Some(until) = guard.paused_until
                && Utc::now() >= until
            {
                guard.paused_until = None;
                guard.enabled = true;
                true
            } else {
                false
            }
        };
        if should_resume {
            info!("timed pause expired; automatically resuming real-time protection");
            let _ = self.apply_runtime(state)?;
        }
        Ok(should_resume)
    }

    /// Updates the watcher polling fallback interval (e.g., when switching protection modes)
    /// and restarts the active monitor cleanly if running.
    ///
    /// Complexity: $O(|watched\_dirs|)$ watcher restart when active.
    pub fn apply_poll_interval(
        &self,
        state: &Arc<UiState>,
        poll_interval_ms: u64,
    ) -> UiResult<ProtectionStatus> {
        let should_restart = {
            let mut guard = self.inner.lock().map_err(|_| UiError::LockPoisoned)?;
            guard.poll_interval_ms = poll_interval_ms.max(100);
            guard.enabled
        };
        if should_restart {
            self.apply_runtime(state)
        } else {
            self.status()
        }
    }

    /// Adds a directory to automatic real-time protection and restarts the watcher.
    ///
    /// Complexity: $O(|watched\_dirs|)$ deduplication and watcher reload.
    pub fn add_folder(&self, state: &Arc<UiState>, dir: PathBuf) -> UiResult<ProtectionStatus> {
        if !dir.is_dir() {
            return Err(UiError::InvalidConfig(format!(
                "la carpeta '{}' no existe o no es un directorio",
                dir.display()
            )));
        }
        let canonical = std::fs::canonicalize(&dir).unwrap_or(dir);
        {
            let mut guard = self.inner.lock().map_err(|_| UiError::LockPoisoned)?;
            if !guard
                .watched_dirs
                .iter()
                .any(|existing| existing == &canonical)
            {
                guard.watched_dirs.push(canonical);
            }
        }
        self.apply_runtime(state)
    }

    /// Removes a directory from automatic real-time protection and restarts the watcher.
    ///
    /// Complexity: $O(|watched\_dirs|)$ filtering and watcher reload.
    pub fn remove_folder(&self, state: &Arc<UiState>, dir: &Path) -> UiResult<ProtectionStatus> {
        let target_canon = std::fs::canonicalize(dir).unwrap_or_else(|_| dir.to_path_buf());
        {
            let mut guard = self.inner.lock().map_err(|_| UiError::LockPoisoned)?;
            guard
                .watched_dirs
                .retain(|existing| existing != dir && existing != &target_canon);
        }
        self.apply_runtime(state)
    }

    /// Signals the active background monitor to stop cleanly during server shutdown.
    ///
    /// Complexity: $O(1)$ signal delivery.
    pub fn stop(&self) {
        if let Ok(mut guard) = self.inner.lock() {
            stop_existing_locked(&mut guard);
            guard.backend = "paused".to_string();
        }
    }

    fn record_auto_event(&self, blocked_threat: Option<String>) -> u64 {
        let Ok(mut guard) = self.inner.lock() else {
            return 0;
        };
        guard.files_checked_auto = guard.files_checked_auto.saturating_add(1);
        guard.last_check_at = Some(Utc::now().to_rfc3339());
        if let Some(summary) = blocked_threat {
            guard.threats_blocked_auto = guard.threats_blocked_auto.saturating_add(1);
            guard.last_event_summary = Some(summary);
        }
        guard.files_checked_auto
    }
}

fn process_realtime_file(state: &UiState, path: &Path) {
    if !path.is_file() {
        return;
    }
    let Ok(engine) = state.engine_snapshot() else {
        return;
    };
    let report = match engine.scan_file(path) {
        Ok(rep) => rep,
        Err(err) => {
            debug!(path = %path.display(), error = %err, "skipped automatic scan on transient file");
            return;
        }
    };

    let quarantine = state.quarantine();
    if let Err(err) = quarantine.record_telemetry(&report) {
        warn!(path = %path.display(), error = %err, "failed persisting real-time scan telemetry");
    }

    let auto_q = state.protection().auto_quarantine_enabled().unwrap_or(true);

    let mut blocked_msg = None;
    if report.verdict == Verdict::Malicious && auto_q && path.exists() {
        match quarantine.quarantine_file(path, Some(&report), None) {
            Ok(rec) => {
                let name = path
                    .file_name()
                    .and_then(|n| n.to_str())
                    .unwrap_or(&rec.original_path);
                info!(
                    quarantine_id = %rec.id,
                    file = %name,
                    "real-time protection automatically isolated threat"
                );
                blocked_msg = Some(format!(
                    "Amenaza bloqueada y aislada automáticamente: {name}"
                ));
                if state.preferences().should_notify() {
                    send_desktop_notification(
                        "Aegis Antivirus — Amenaza bloqueada",
                        &format!("Se aisló automáticamente '{name}' en Cuarentena."),
                    );
                }
            }
            Err(err) => {
                warn!(path = %path.display(), error = %err, "automatic quarantine failed");
            }
        }
    } else if report.verdict == Verdict::Malicious {
        let name = path
            .file_name()
            .and_then(|n| n.to_str())
            .unwrap_or(&report.target);
        blocked_msg = Some(format!("Amenaza detectada en tiempo real: {name}"));
        if state.preferences().should_notify() {
            send_desktop_notification(
                "Aegis Antivirus — Amenaza detectada",
                &format!("Se detectó un archivo peligroso: '{name}'."),
            );
        }
    }

    let checked = state.protection().record_auto_event(blocked_msg);
    if checked > 0 && checked.is_multiple_of(AUTO_COMPACT_EVERY_EVENTS) {
        let _ = quarantine.compact_storage(AUTO_KEEP_TELEMETRY, AUTO_KEEP_ALERTS, false);
    }
}

fn stop_existing_locked(guard: &mut ProtectionInner) {
    if let Some(stop_tx) = guard.active_stop.take() {
        let _ = stop_tx.send(true);
    }
    if let Some(handle) = guard.active_task.take() {
        handle.abort();
    }
}

fn snapshot_locked(guard: &ProtectionInner) -> ProtectionStatus {
    ProtectionStatus {
        enabled: guard.enabled,
        auto_quarantine: guard.auto_quarantine,
        backend: guard.backend.clone(),
        watched_dirs: guard
            .watched_dirs
            .iter()
            .map(|p| p.display().to_string())
            .collect(),
        files_checked_auto: guard.files_checked_auto,
        threats_blocked_auto: guard.threats_blocked_auto,
        last_check_at: guard.last_check_at.clone(),
        last_event_summary: guard.last_event_summary.clone(),
        paused_until: guard.paused_until.map(|t| t.to_rfc3339()),
    }
}

/// Discovers sensible user-facing directories (`Downloads`/`Descargas`, `Desktop`/`Escritorio`)
/// that currently exist on the system for zero-configuration automatic protection.
///
/// Complexity: $O(1)$ filesystem metadata checks.
pub fn discover_default_watch_dirs() -> Vec<PathBuf> {
    let mut dirs = Vec::new();
    let Some(home) = std::env::var_os("HOME").or_else(|| std::env::var_os("USERPROFILE")) else {
        return dirs;
    };
    let home_path = PathBuf::from(home);
    for candidate in ["Downloads", "Descargas", "Desktop", "Escritorio"] {
        let path = home_path.join(candidate);
        if path.is_dir() {
            let canon = std::fs::canonicalize(&path).unwrap_or(path);
            if !dirs.iter().any(|existing| existing == &canon) {
                dirs.push(canon);
            }
        }
    }
    dirs
}
