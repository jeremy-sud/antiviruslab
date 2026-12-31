//! `av-monitor`: Real-time filesystem monitoring abstractions and watchers for Aegis EDR.
//!
//! Isolates OS-facing filesystem event observation from pure scanning logic (`av-core`)
//! and daemon orchestration (`av-daemon`). Supports native Linux `fanotify`
//! (`FAN_OPEN_PERM` / `FAN_CLOSE_WRITE`) with automatic unprivileged fallback to
//! [`PollingFileMonitor`].

pub mod error;
pub mod event;
pub mod fanotify;
pub mod process;
pub mod watcher;

use tracing::warn;

pub use error::{MonitorError, MonitorResult};
pub use event::{
    AccessDecision, FanotifyMode, MonitorBackendKind, MonitorEvent, MonitorEventKind,
    MonitorPreference, WatchConfig,
};
pub use fanotify::{FanotifyFileMonitor, PermissionCallback, path_matches_scope};
pub use process::{
    EBPF_PROBE_SPECS, EbpfProbeSpec, LinuxProcfsProcessMonitor, ProcessBackendKind, ProcessEvent,
    ProcessEventKind, ProcessMonitorConfig, ProcessMonitorPreference, ProcessTelemetryMonitor,
    check_ebpf_readiness, is_memfd_exe_path, parse_proc_net_ipv4_endpoint,
    parse_proc_net_ipv6_endpoint, select_process_monitor,
};
pub use watcher::{FileMonitor, PollingFileMonitor};

/// Selects and instantiates the appropriate [`FileMonitor`] according to `preference`.
///
/// - [`MonitorPreference::Polling`]: always instantiates [`PollingFileMonitor`].
/// - [`MonitorPreference::Fanotify`]: requires [`FanotifyFileMonitor`] and propagates
///   privilege or platform errors directly.
/// - [`MonitorPreference::Auto`]: attempts [`FanotifyFileMonitor`] first and falls back
///   gracefully to [`PollingFileMonitor`] if running without `CAP_SYS_ADMIN` or on non-Linux OS.
///
/// Complexity: $O(|roots|)$ validation and OS handle setup.
pub fn select_monitor(
    config: WatchConfig,
    preference: MonitorPreference,
    fanotify_mode: FanotifyMode,
    decider: Option<PermissionCallback>,
) -> MonitorResult<Box<dyn FileMonitor>> {
    match preference {
        MonitorPreference::Polling => Ok(Box::new(PollingFileMonitor::new(config)?)),
        MonitorPreference::Fanotify => Ok(Box::new(FanotifyFileMonitor::new(
            config,
            fanotify_mode,
            decider,
        )?)),
        MonitorPreference::Auto => {
            match FanotifyFileMonitor::new(config.clone(), fanotify_mode, decider) {
                Ok(monitor) => Ok(Box::new(monitor)),
                Err(
                    err @ (MonitorError::InsufficientPrivileges(_)
                    | MonitorError::UnsupportedPlatform(_)),
                ) => {
                    warn!(
                        reason = %err,
                        "Linux fanotify unavailable; falling back to portable PollingFileMonitor"
                    );
                    Ok(Box::new(PollingFileMonitor::new(config)?))
                }
                Err(other) => Err(other),
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use std::time::Duration;

    use super::*;

    #[test]
    fn auto_selection_falls_back_cleanly_without_root() -> Result<(), Box<dyn std::error::Error>> {
        let dir = tempfile::tempdir()?;
        let cfg = WatchConfig {
            roots: vec![dir.path().to_path_buf()],
            exclude_prefixes: Vec::new(),
            poll_interval: Duration::from_millis(50),
            recursive: true,
        };
        let monitor = select_monitor(cfg, MonitorPreference::Auto, FanotifyMode::Observe, None)?;
        assert!(matches!(
            monitor.backend_kind(),
            MonitorBackendKind::LinuxFanotify | MonitorBackendKind::Polling
        ));
        Ok(())
    }
}
