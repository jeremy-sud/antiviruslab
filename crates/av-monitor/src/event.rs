//! Cross-platform filesystem monitoring event types and watch configuration.

use std::path::PathBuf;
use std::time::Duration;

use chrono::{DateTime, Utc};
use serde::{Deserialize, Serialize};

use crate::error::{MonitorError, MonitorResult};

/// Monitoring backend mechanism used to observe filesystem activity.
///
/// Designed for Linux-first deployments (`fanotify`/`eBPF`) and portable fallback
/// polling, with extensible abstractions prepared for Windows `ETW`/`AMSI`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum MonitorBackendKind {
    /// Portable periodic metadata-diff directory watcher (requires no elevated capabilities).
    Polling,
    /// Linux kernel `fanotify` on-access interception backend (`FAN_OPEN_PERM` / `FAN_CLOSE_WRITE`).
    LinuxFanotify,
    /// Windows ETW / AMSI real-time telemetry backend.
    WindowsEtwAmsi,
}

/// Requested backend preference when initializing a monitor via [`crate::select_monitor`].
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum MonitorPreference {
    /// Prefer Linux `fanotify` on Linux or Windows `ETW/AMSI` on Windows; fall back cleanly to [`MonitorBackendKind::Polling`].
    #[default]
    Auto,
    /// Require Linux `fanotify` (fails with [`MonitorError::InsufficientPrivileges`] if unprivileged).
    Fanotify,
    /// Require Windows `ETW`/`AMSI` backend (fails with [`MonitorError::UnsupportedPlatform`] outside Windows).
    WindowsEtwAmsi,
    /// Always use the portable unprivileged [`PollingFileMonitor`](crate::PollingFileMonitor).
    Polling,
}

/// Operating mode for Linux `fanotify` interception.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum FanotifyMode {
    /// Non-blocking audit/notification mode (`FAN_CLASS_NOTIF` + `FAN_CLOSE_WRITE`).
    #[default]
    Observe,
    /// Synchronous preventive mode (`FAN_CLASS_CONTENT` + `FAN_OPEN_PERM | FAN_CLOSE_WRITE`).
    /// Requires a decision callback to allow or deny file opens before processes access the file.
    Enforce,
}

/// Synchronous access verdict returned to the Linux kernel for `FAN_OPEN_PERM` events.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum AccessDecision {
    /// Permit the requesting process to open the file (`FAN_ALLOW`).
    Allow,
    /// Block the requesting process with `EPERM` (`FAN_DENY`).
    Deny,
}

/// Type of filesystem mutation observed by a [`crate::watcher::FileMonitor`].
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum MonitorEventKind {
    /// A new regular file appeared in a watched directory.
    Created,
    /// An existing regular file was modified or closed after writing (`FAN_CLOSE_WRITE`).
    Modified,
    /// A previously observed regular file was removed or moved out of scope.
    Removed,
    /// A process requested permission to open a file (`FAN_OPEN_PERM`).
    OpenPermissionRequested,
}

/// Structured filesystem change event emitted to downstream scanning pipelines.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct MonitorEvent {
    /// Path to the affected file.
    pub path: PathBuf,
    /// Kind of change observed.
    pub kind: MonitorEventKind,
    /// Backend that generated the event.
    pub backend: MonitorBackendKind,
    /// UTC timestamp when the change was observed.
    pub observed_at: DateTime<Utc>,
    /// Current file size in bytes when available (`None` for removals).
    pub size_bytes: Option<u64>,
    /// Originating OS process ID when provided by kernel backends (e.g., `fanotify`).
    pub pid: Option<i32>,
    /// Access decision enforced when `kind == MonitorEventKind::OpenPermissionRequested`.
    pub decision: Option<AccessDecision>,
}

/// Configuration controlling which paths a monitor observes and how exclusions are applied.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct WatchConfig {
    /// Root directories or files to monitor.
    pub roots: Vec<PathBuf>,
    /// Directory prefixes explicitly ignored (e.g., the quarantine vault to prevent scan loops).
    pub exclude_prefixes: Vec<PathBuf>,
    /// Polling cadence for interval-based watchers.
    pub poll_interval: Duration,
    /// Whether subdirectories under each root should be monitored recursively.
    pub recursive: bool,
}

impl WatchConfig {
    /// Validates that at least one existing watch root is configured and `poll_interval` is non-zero.
    ///
    /// Complexity: $O(|roots|)$ filesystem existence checks.
    pub fn validate(&self) -> MonitorResult<()> {
        if self.roots.is_empty() {
            return Err(MonitorError::InvalidConfig(
                "at least one watch root must be configured".to_string(),
            ));
        }
        if self.poll_interval.is_zero() {
            return Err(MonitorError::InvalidConfig(
                "poll_interval must be greater than zero".to_string(),
            ));
        }
        for root in &self.roots {
            if !root.exists() {
                return Err(MonitorError::MissingRoot(root.clone()));
            }
        }
        Ok(())
    }
}
