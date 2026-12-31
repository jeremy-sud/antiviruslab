//! Native Linux `fanotify` on-access filesystem monitor (`FAN_OPEN_PERM` and `FAN_CLOSE_WRITE`).
//!
//! Built exclusively on the safe `nix::sys::fanotify` and `nix::poll` wrappers so the
//! crate strictly honors `#![forbid(unsafe_code)]`.
//!
//! Safety guarantees against kernel deadlocks:
//! - Events originating from the monitor's own PID are always immediately permitted (`FAN_ALLOW`)
//!   and never re-scanned, preventing recursive self-deadlocks during `FAN_OPEN_PERM`.
//! - Events outside configured `roots` or inside `exclude_prefixes` receive immediate `FAN_ALLOW`.
//! - Every `FAN_OPEN_PERM` event receives a deterministic response (`FAN_ALLOW` or `FAN_DENY`)
//!   even if path resolution fails or downstream channels are full.

use std::path::{Path, PathBuf};
use std::sync::Arc;

use crate::event::AccessDecision;

/// Thread-safe synchronous callback evaluated during [`crate::event::FanotifyMode::Enforce`] on `FAN_OPEN_PERM`
/// events to determine whether the kernel should allow or deny file access.
pub type PermissionCallback = Arc<dyn Fn(&Path) -> AccessDecision + Send + Sync>;

/// Evaluates whether `candidate` falls inside `roots` and outside `exclude_prefixes`.
///
/// Complexity: $O(|roots| + |exclude\_prefixes|)$ path prefix checks.
pub fn path_matches_scope(
    candidate: &Path,
    roots: &[PathBuf],
    exclude_prefixes: &[PathBuf],
) -> bool {
    if exclude_prefixes
        .iter()
        .any(|prefix| candidate.starts_with(prefix))
    {
        return false;
    }
    roots.iter().any(|root| candidate.starts_with(root))
}

#[cfg(target_os = "linux")]
mod linux_impl {
    use std::fs::{self, File};
    use std::os::fd::{AsFd, AsRawFd};
    use std::path::{Path, PathBuf};

    use chrono::Utc;
    use nix::errno::Errno;
    use nix::poll::{PollFd, PollFlags, PollTimeout, poll};
    use nix::sys::fanotify::{
        EventFFlags, Fanotify, FanotifyEvent, FanotifyResponse, InitFlags, MarkFlags, MaskFlags,
        Response,
    };
    use tokio::sync::{mpsc, watch};
    use tokio::task::JoinHandle;
    use tracing::{debug, info, warn};

    use super::{PermissionCallback, path_matches_scope};
    use crate::error::{MonitorError, MonitorResult};
    use crate::event::{
        AccessDecision, FanotifyMode, MonitorBackendKind, MonitorEvent, MonitorEventKind,
        WatchConfig,
    };
    use crate::watcher::FileMonitor;

    /// Poll timeout per iteration (100 ms) to keep shutdown responsive without busy-spinning.
    const POLL_TIMEOUT_MS: u16 = 100;

    /// Linux kernel `fanotify` filesystem monitor supporting both non-blocking observation
    /// (`FAN_CLOSE_WRITE`) and synchronous preventive interception (`FAN_OPEN_PERM`).
    pub struct FanotifyFileMonitor {
        fanotify: Fanotify,
        mode: FanotifyMode,
        roots: Vec<PathBuf>,
        exclude_prefixes: Vec<PathBuf>,
        decider: Option<PermissionCallback>,
    }

    impl FanotifyFileMonitor {
        /// Initializes a `fanotify` group and registers mount-level marks covering `config.roots`.
        ///
        /// Requires `CAP_SYS_ADMIN` (typically root or hardened `systemd` unit with
        /// `CapabilityBoundingSet=CAP_SYS_ADMIN CAP_DAC_READ_SEARCH`).
        /// Returns [`MonitorError::InsufficientPrivileges`] when the kernel denies `fanotify_init`
        /// or `fanotify_mark` with `EPERM`/`EACCES`.
        ///
        /// Complexity: $O(|roots|)$ syscalls.
        pub fn new(
            config: WatchConfig,
            mode: FanotifyMode,
            decider: Option<PermissionCallback>,
        ) -> MonitorResult<Self> {
            config.validate()?;

            let mut init_flags = InitFlags::FAN_CLOEXEC | InitFlags::FAN_NONBLOCK;
            init_flags |= match mode {
                FanotifyMode::Observe => InitFlags::FAN_CLASS_NOTIF,
                FanotifyMode::Enforce => InitFlags::FAN_CLASS_CONTENT,
            };

            let event_f_flags =
                EventFFlags::O_RDONLY | EventFFlags::O_LARGEFILE | EventFFlags::O_CLOEXEC;
            let fanotify = Fanotify::init(init_flags, event_f_flags).map_err(map_nix_errno)?;

            let mut mask = MaskFlags::FAN_CLOSE_WRITE;
            if mode == FanotifyMode::Enforce {
                mask |= MaskFlags::FAN_OPEN_PERM;
            }

            let mark_flags = MarkFlags::FAN_MARK_ADD | MarkFlags::FAN_MARK_MOUNT;

            let mut canonical_roots = Vec::with_capacity(config.roots.len());
            for root in &config.roots {
                let canonical = fs::canonicalize(root).unwrap_or_else(|_| root.clone());
                let dir_file = File::open(&canonical).map_err(|err| MonitorError::Io {
                    path: canonical.clone(),
                    source: err,
                })?;

                fanotify
                    .mark(mark_flags, mask, &dir_file, Option::<&Path>::None)
                    .map_err(map_nix_errno)?;
                canonical_roots.push(canonical);
            }

            let canonical_excludes = config
                .exclude_prefixes
                .iter()
                .map(|p| fs::canonicalize(p).unwrap_or_else(|_| p.clone()))
                .collect();

            info!(
                mode = ?mode,
                roots = canonical_roots.len(),
                "initialized Linux fanotify monitor"
            );

            Ok(Self {
                fanotify,
                mode,
                roots: canonical_roots,
                exclude_prefixes: canonical_excludes,
                decider,
            })
        }

        /// Returns the active [`FanotifyMode`] (`Observe` or `Enforce`).
        ///
        /// Complexity: $O(1)$ time and space.
        pub const fn mode(&self) -> FanotifyMode {
            self.mode
        }

        fn handle_event(
            &self,
            event: &FanotifyEvent,
            self_pid: i32,
            tx: &mpsc::Sender<MonitorEvent>,
        ) {
            let mask = event.mask();
            if mask.contains(MaskFlags::FAN_Q_OVERFLOW) {
                warn!("Linux fanotify event queue overflowed; some events may have been dropped");
                return;
            }

            let Some(fd) = event.fd() else {
                return;
            };

            let is_perm = mask.contains(MaskFlags::FAN_OPEN_PERM);
            let event_pid = event.pid();

            // Never intercept or scan our own process's file opens (prevents deadlock).
            if event_pid == self_pid {
                if is_perm {
                    self.respond_allow(fd);
                }
                return;
            }

            let proc_link = format!("/proc/self/fd/{}", fd.as_raw_fd());
            let Ok(resolved_path) = fs::read_link(&proc_link) else {
                if is_perm {
                    self.respond_allow(fd);
                }
                return;
            };

            if !path_matches_scope(&resolved_path, &self.roots, &self.exclude_prefixes) {
                if is_perm {
                    self.respond_allow(fd);
                }
                return;
            }

            let size_bytes = fs::metadata(&resolved_path).ok().map(|m| m.len());

            if is_perm {
                let decision = match &self.decider {
                    Some(cb) => cb(&resolved_path),
                    None => AccessDecision::Allow,
                };
                let kernel_response = match decision {
                    AccessDecision::Allow => Response::FAN_ALLOW,
                    AccessDecision::Deny => Response::FAN_DENY,
                };
                if let Err(err) = self
                    .fanotify
                    .write_response(FanotifyResponse::new(fd, kernel_response))
                {
                    warn!(
                        path = %resolved_path.display(),
                        error = %err,
                        "failed writing fanotify permission response"
                    );
                }

                let monitor_event = MonitorEvent {
                    path: resolved_path,
                    kind: MonitorEventKind::OpenPermissionRequested,
                    backend: MonitorBackendKind::LinuxFanotify,
                    observed_at: Utc::now(),
                    size_bytes,
                    pid: Some(event_pid),
                    decision: Some(decision),
                };
                let _ = tx.blocking_send(monitor_event);
                return;
            }

            if mask.contains(MaskFlags::FAN_CLOSE_WRITE) {
                let monitor_event = MonitorEvent {
                    path: resolved_path,
                    kind: MonitorEventKind::Modified,
                    backend: MonitorBackendKind::LinuxFanotify,
                    observed_at: Utc::now(),
                    size_bytes,
                    pid: Some(event_pid),
                    decision: None,
                };
                let _ = tx.blocking_send(monitor_event);
            }
        }

        fn respond_allow(&self, fd: std::os::fd::BorrowedFd<'_>) {
            let _ = self
                .fanotify
                .write_response(FanotifyResponse::new(fd, Response::FAN_ALLOW));
        }
    }

    impl FileMonitor for FanotifyFileMonitor {
        fn backend_kind(&self) -> MonitorBackendKind {
            MonitorBackendKind::LinuxFanotify
        }

        fn start(
            self: Box<Self>,
            tx: mpsc::Sender<MonitorEvent>,
            shutdown: watch::Receiver<bool>,
        ) -> JoinHandle<MonitorResult<()>> {
            tokio::task::spawn_blocking(move || {
                let self_pid = i32::try_from(std::process::id()).unwrap_or(0);
                debug!(pid = self_pid, mode = ?self.mode, "Linux fanotify reader loop started");

                loop {
                    if *shutdown.borrow() || tx.is_closed() {
                        debug!("Linux fanotify reader loop shutting down");
                        return Ok(());
                    }

                    let mut poll_fds = [PollFd::new(self.fanotify.as_fd(), PollFlags::POLLIN)];
                    match poll(&mut poll_fds, PollTimeout::from(POLL_TIMEOUT_MS)) {
                        Ok(0) => continue,
                        Ok(_) => match self.fanotify.read_events() {
                            Ok(events) => {
                                for event in &events {
                                    if !event.check_version() {
                                        warn!(
                                            version = event.version(),
                                            "skipping fanotify event with mismatched kernel version"
                                        );
                                        continue;
                                    }
                                    self.handle_event(event, self_pid, &tx);
                                }
                            }
                            Err(Errno::EAGAIN | Errno::EINTR) => continue,
                            Err(err) => return Err(map_nix_errno(err)),
                        },
                        Err(Errno::EINTR) => continue,
                        Err(err) => return Err(map_nix_errno(err)),
                    }
                }
            })
        }
    }

    fn map_nix_errno(errno: Errno) -> MonitorError {
        match errno {
            Errno::EPERM | Errno::EACCES => MonitorError::InsufficientPrivileges(format!(
                "fanotify requires CAP_SYS_ADMIN ({errno})"
            )),
            Errno::ENOSYS => MonitorError::UnsupportedPlatform(
                "kernel does not support fanotify (ENOSYS)".to_string(),
            ),
            other => MonitorError::System(format!("fanotify syscall failed: {other}")),
        }
    }
}

#[cfg(target_os = "linux")]
pub use linux_impl::FanotifyFileMonitor;

/// Non-Linux fallback wrapper returning [`MonitorError::UnsupportedPlatform`] cleanly
/// so cross-platform crates compile cleanly on Windows and macOS.
#[cfg(not(target_os = "linux"))]
pub struct FanotifyFileMonitor;

#[cfg(not(target_os = "linux"))]
impl FanotifyFileMonitor {
    /// Always returns [`MonitorError::UnsupportedPlatform`] on non-Linux targets.
    ///
    /// Complexity: $O(1)$ time and space.
    pub fn new(
        _config: crate::event::WatchConfig,
        _mode: crate::event::FanotifyMode,
        _decider: Option<PermissionCallback>,
    ) -> crate::error::MonitorResult<Self> {
        Err(crate::error::MonitorError::UnsupportedPlatform(
            "fanotify is only supported on Linux".to_string(),
        ))
    }
}

#[cfg(not(target_os = "linux"))]
impl crate::watcher::FileMonitor for FanotifyFileMonitor {
    fn backend_kind(&self) -> crate::event::MonitorBackendKind {
        crate::event::MonitorBackendKind::LinuxFanotify
    }

    fn start(
        self: Box<Self>,
        _tx: tokio::sync::mpsc::Sender<crate::event::MonitorEvent>,
        _shutdown: tokio::sync::watch::Receiver<bool>,
    ) -> tokio::task::JoinHandle<crate::error::MonitorResult<()>> {
        tokio::spawn(async {
            Err(crate::error::MonitorError::UnsupportedPlatform(
                "fanotify is only supported on Linux".to_string(),
            ))
        })
    }
}

#[cfg(test)]
mod tests {
    use std::time::Duration;

    use super::*;
    use crate::error::MonitorError;
    use crate::event::{FanotifyMode, MonitorBackendKind, WatchConfig};
    use crate::watcher::FileMonitor;

    #[test]
    fn scope_filter_honors_roots_and_exclusions() {
        let roots = vec![PathBuf::from("/srv/app")];
        let excludes = vec![PathBuf::from("/srv/app/quarantine")];

        assert!(path_matches_scope(
            Path::new("/srv/app/uploads/sample.bin"),
            &roots,
            &excludes
        ));
        assert!(!path_matches_scope(
            Path::new("/srv/app/quarantine/blob.qbin"),
            &roots,
            &excludes
        ));
        assert!(!path_matches_scope(
            Path::new("/etc/passwd"),
            &roots,
            &excludes
        ));
    }

    #[test]
    fn fanotify_init_handles_unprivileged_environment_gracefully()
    -> Result<(), Box<dyn std::error::Error>> {
        let tmp = tempfile::tempdir()?;
        let cfg = WatchConfig {
            roots: vec![tmp.path().to_path_buf()],
            exclude_prefixes: Vec::new(),
            poll_interval: Duration::from_millis(50),
            recursive: true,
        };

        match FanotifyFileMonitor::new(cfg, FanotifyMode::Observe, None) {
            Ok(monitor) => {
                assert_eq!(monitor.backend_kind(), MonitorBackendKind::LinuxFanotify);
            }
            Err(MonitorError::InsufficientPrivileges(_) | MonitorError::UnsupportedPlatform(_)) => {
                // Expected in standard unprivileged CI / user shells without CAP_SYS_ADMIN.
            }
            Err(other) => {
                return Err(format!("unexpected fanotify initialization error: {other}").into());
            }
        }
        Ok(())
    }
}
