//! Filesystem monitor trait and portable async polling implementation.

use std::collections::HashMap;
use std::fs;
use std::path::{Path, PathBuf};
use std::time::SystemTime;

use chrono::Utc;
use tokio::sync::{mpsc, watch};
use tokio::task::JoinHandle;
use tracing::{debug, warn};
use walkdir::WalkDir;

use crate::error::{MonitorError, MonitorResult};
use crate::event::{MonitorBackendKind, MonitorEvent, MonitorEventKind, WatchConfig};

/// Common interface implemented by OS-specific and portable filesystem monitors.
pub trait FileMonitor: Send + Sync {
    /// Identifies the underlying monitoring backend.
    ///
    /// Complexity: $O(1)$ time and space.
    fn backend_kind(&self) -> MonitorBackendKind;

    /// Spawns the asynchronous monitoring loop, forwarding events into `tx` until
    /// `shutdown` transitions to `true` or `tx` is closed.
    ///
    /// Complexity: $O(1)$ to spawn; steady-state cost depends on backend implementation.
    fn start(
        self: Box<Self>,
        tx: mpsc::Sender<MonitorEvent>,
        shutdown: watch::Receiver<bool>,
    ) -> JoinHandle<MonitorResult<()>>;
}

/// Lightweight file fingerprint used to detect modifications between polling intervals.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct FileStamp {
    size: u64,
    modified: Option<SystemTime>,
}

/// Portable, unprivileged asynchronous filesystem watcher built on `tokio::time::interval`.
///
/// Captures an initial baseline snapshot on startup and emits [`MonitorEvent`]s whenever
/// regular files are created, modified, or removed outside excluded prefixes.
#[derive(Debug, Clone)]
pub struct PollingFileMonitor {
    config: WatchConfig,
}

impl PollingFileMonitor {
    /// Creates a new [`PollingFileMonitor`] after validating `config`.
    ///
    /// Complexity: $O(|roots|)$ validation time.
    pub fn new(config: WatchConfig) -> MonitorResult<Self> {
        config.validate()?;
        Ok(Self { config })
    }

    /// Captures a snapshot of all regular files under configured watch roots, honoring exclusions.
    fn snapshot(&self) -> HashMap<PathBuf, FileStamp> {
        let mut map = HashMap::new();
        let max_depth = if self.config.recursive { usize::MAX } else { 1 };

        for root in &self.config.roots {
            if self.is_excluded(root) {
                continue;
            }
            for entry_res in WalkDir::new(root).max_depth(max_depth).follow_links(false) {
                let entry = match entry_res {
                    Ok(e) => e,
                    Err(err) => {
                        warn!(error = %err, "monitor skipped unreadable directory entry");
                        continue;
                    }
                };

                let path = entry.path();
                if self.is_excluded(path) || !entry.file_type().is_file() {
                    continue;
                }

                if let Ok(meta) = fs::metadata(path) {
                    map.insert(
                        path.to_path_buf(),
                        FileStamp {
                            size: meta.len(),
                            modified: meta.modified().ok(),
                        },
                    );
                }
            }
        }
        map
    }

    fn is_excluded(&self, path: &Path) -> bool {
        self.config
            .exclude_prefixes
            .iter()
            .any(|prefix| path.starts_with(prefix))
    }
}

impl FileMonitor for PollingFileMonitor {
    fn backend_kind(&self) -> MonitorBackendKind {
        MonitorBackendKind::Polling
    }

    fn start(
        self: Box<Self>,
        tx: mpsc::Sender<MonitorEvent>,
        mut shutdown: watch::Receiver<bool>,
    ) -> JoinHandle<MonitorResult<()>> {
        // Capture the baseline synchronously before spawning so any filesystem mutation
        // occurring after `start()` returns is guaranteed to be observed.
        let mut baseline = self.snapshot();
        tokio::spawn(async move {
            debug!(
                roots = self.config.roots.len(),
                baseline_files = baseline.len(),
                "polling filesystem monitor started"
            );

            let mut ticker = tokio::time::interval(self.config.poll_interval);
            ticker.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
            // Consume immediate first tick so baseline settles before diffing.
            ticker.tick().await;

            loop {
                tokio::select! {
                    changed = shutdown.changed() => {
                        if changed.is_err() || *shutdown.borrow() {
                            debug!("polling filesystem monitor shutting down");
                            return Ok(());
                        }
                    }
                    _ = ticker.tick() => {
                        let current = self.snapshot();
                        let now = Utc::now();

                        for (path, stamp) in &current {
                            let event_kind = match baseline.get(path) {
                                None => Some(MonitorEventKind::Created),
                                Some(prev) if prev != stamp => Some(MonitorEventKind::Modified),
                                Some(_) => None,
                            };

                            if let Some(kind) = event_kind {
                                let event = MonitorEvent {
                                    path: path.clone(),
                                    kind,
                                    backend: MonitorBackendKind::Polling,
                                    observed_at: now,
                                    size_bytes: Some(stamp.size),
                                    pid: None,
                                    decision: None,
                                };
                                if tx.send(event).await.is_err() {
                                    return Err(MonitorError::ChannelClosed);
                                }
                            }
                        }

                        for old_path in baseline.keys() {
                            if !current.contains_key(old_path) {
                                let event = MonitorEvent {
                                    path: old_path.clone(),
                                    kind: MonitorEventKind::Removed,
                                    backend: MonitorBackendKind::Polling,
                                    observed_at: now,
                                    size_bytes: None,
                                    pid: None,
                                    decision: None,
                                };
                                if tx.send(event).await.is_err() {
                                    return Err(MonitorError::ChannelClosed);
                                }
                            }
                        }

                        baseline = current;
                    }
                }
            }
        })
    }
}

#[cfg(test)]
mod tests {
    use std::time::Duration;

    use super::*;

    #[tokio::test]
    async fn detects_created_modified_removed_and_honors_exclusions()
    -> Result<(), Box<dyn std::error::Error>> {
        let dir = tempfile::tempdir()?;
        let excluded_dir = dir.path().join("excluded");
        fs::create_dir_all(&excluded_dir)?;

        let config = WatchConfig {
            roots: vec![dir.path().to_path_buf()],
            exclude_prefixes: vec![excluded_dir.clone()],
            poll_interval: Duration::from_millis(25),
            recursive: true,
        };

        let monitor = Box::new(PollingFileMonitor::new(config)?);
        assert_eq!(monitor.backend_kind(), MonitorBackendKind::Polling);

        let (tx, mut rx) = mpsc::channel(32);
        let (shutdown_tx, shutdown_rx) = watch::channel(false);
        let handle = monitor.start(tx, shutdown_rx);

        // File in excluded prefix must never generate an event.
        fs::write(excluded_dir.join("ignored.bin"), b"ignored")?;

        // File in watched root must emit Created.
        let target = dir.path().join("watched.txt");
        fs::write(&target, b"v1")?;

        let created = tokio::time::timeout(Duration::from_secs(2), rx.recv())
            .await?
            .ok_or("expected created event")?;
        assert_eq!(created.path, target);
        assert_eq!(created.kind, MonitorEventKind::Created);

        // Modify file size -> emits Modified.
        fs::write(&target, b"v2-longer-content")?;
        let modified = tokio::time::timeout(Duration::from_secs(2), rx.recv())
            .await?
            .ok_or("expected modified event")?;
        assert_eq!(modified.path, target);
        assert_eq!(modified.kind, MonitorEventKind::Modified);

        // Remove file -> emits Removed.
        fs::remove_file(&target)?;
        let removed = tokio::time::timeout(Duration::from_secs(2), rx.recv())
            .await?
            .ok_or("expected removed event")?;
        assert_eq!(removed.path, target);
        assert_eq!(removed.kind, MonitorEventKind::Removed);

        let _ = shutdown_tx.send(true);
        handle.await??;
        Ok(())
    }
}
