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

    /// Insufficient OS capabilities (e.g., missing `CAP_SYS_ADMIN` for Linux `fanotify`).
    #[error("insufficient privileges for monitor backend: {0}")]
    InsufficientPrivileges(String),

    /// Requested kernel monitoring backend is not available on this OS target.
    #[error("unsupported platform for monitor backend: {0}")]
    UnsupportedPlatform(String),

    /// Kernel syscall error reported by the OS monitoring subsystem.
    #[error("OS monitor subsystem error: {0}")]
    System(String),

    /// Downstream event receiver channel closed unexpectedly.
    #[error("monitor event channel closed")]
    ChannelClosed,
}
