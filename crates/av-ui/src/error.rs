//! Error types for the Aegis EDR local web security console (`av-ui`).

use std::net::SocketAddr;

use thiserror::Error;

/// Convenience result alias for `av-ui` operations.
pub type UiResult<T> = Result<T, UiError>;

/// Errors produced while configuring, starting, or serving [`crate::UiServer`].
#[derive(Debug, Error)]
pub enum UiError {
    /// Core scanning engine error.
    #[error("scan engine error: {0}")]
    Core(#[from] av_core::EngineError),

    /// Quarantine vault or SQLite catalog error.
    #[error("quarantine error: {0}")]
    Quarantine(#[from] av_quarantine::QuarantineError),

    /// Underlying filesystem or network I/O error.
    #[error("I/O error: {0}")]
    Io(#[from] std::io::Error),

    /// Refused to bind the local console to a non-loopback address without explicit opt-in.
    #[error("refusing to bind UI server to non-loopback address '{0}' without allow_remote=true")]
    NonLoopbackForbidden(SocketAddr),

    /// Invalid configuration parameter supplied by caller.
    #[error("invalid UI configuration: {0}")]
    InvalidConfig(String),

    /// OS CSPRNG entropy failure when generating the 256-bit anti-CSRF session token.
    #[error("CSPRNG failure generating UI session token: {0}")]
    Entropy(String),

    /// Internal synchronization lock was poisoned.
    #[error("internal synchronization lock poisoned")]
    LockPoisoned,

    /// Blocking worker task panicked or failed to join.
    #[error("worker task join failure: {0}")]
    TaskJoin(String),
}
