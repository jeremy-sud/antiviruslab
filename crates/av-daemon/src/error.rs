//! Error types for the asynchronous background scanning daemon (`av-daemon`).

use thiserror::Error;

/// Convenience result alias for `av-daemon` operations.
pub type DaemonResult<T> = Result<T, DaemonError>;

/// Errors returned while initializing, configuring, or running [`crate::DaemonService`].
#[derive(Debug, Error)]
pub enum DaemonError {
    /// Core scanning engine failure.
    #[error("scan engine error: {0}")]
    Core(#[from] av_core::EngineError),

    /// Quarantine vault or SQLite catalog failure.
    #[error("quarantine error: {0}")]
    Quarantine(#[from] av_quarantine::QuarantineError),

    /// Filesystem monitor setup or runtime error.
    #[error("monitor error: {0}")]
    Monitor(#[from] av_monitor::MonitorError),

    /// Underlying filesystem or OS signal I/O error.
    #[error("daemon I/O error: {0}")]
    Io(#[from] std::io::Error),

    /// Background blocking scan task panicked or was cancelled.
    #[error("worker task join failure: {0}")]
    TaskJoin(String),

    /// Invalid daemon runtime configuration.
    #[error("invalid daemon configuration: {0}")]
    InvalidConfig(String),
}
