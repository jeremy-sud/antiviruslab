//! Error types for the Aegis EDR command-line interface (`av-cli`).

use thiserror::Error;

/// Convenience result alias for `av-cli` command handlers.
pub type CliResult<T> = Result<T, CliError>;

/// Errors surfaced by `av-cli` subcommands.
#[derive(Debug, Error)]
pub enum CliError {
    /// Core scanning engine failure.
    #[error("scan engine error: {0}")]
    Engine(#[from] av_core::EngineError),

    /// Quarantine vault or SQLite catalog failure.
    #[error("quarantine error: {0}")]
    Quarantine(#[from] av_quarantine::QuarantineError),

    /// JSON output serialization failure.
    #[error("JSON serialization error: {0}")]
    Json(#[from] serde_json::Error),

    /// Underlying filesystem or output stream I/O error.
    #[error("I/O error: {0}")]
    Io(#[from] std::io::Error),
}
