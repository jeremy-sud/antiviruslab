//! Error types for real-time filesystem monitoring (`av-monitor`).

use std::path::PathBuf;

use thiserror::Error;

/// Convenience result alias for `av-monitor` operations.
pub type MonitorResult<T> = Result<T, MonitorError>;

/// Errors produced when configuring or running a filesystem monitor.
#[derive(Debug, Error)]
pub enum MonitorError {
    /// Filesystem I/O failure while inspecting a watched path.
    #[error("monitor I/O error on '{}': {source}", path.display())]
    Io {
        /// Path where the I/O failure occurred.
        path: PathBuf,
        /// Underlying OS error.
        #[source]
        source: std::io::Error,
    },

    /// Watch configuration is invalid (e.g., empty watch list or zero interval).
    #[error("invalid monitor configuration: {0}")]
    InvalidConfig(String),

    /// A configured watch root does not exist on disk.
    #[error("watch root does not exist: '{}'", .0.display())]
    MissingRoot(PathBuf),

    /// Downstream event receiver channel closed unexpectedly.
    #[error("monitor event channel closed")]
    ChannelClosed,
}
