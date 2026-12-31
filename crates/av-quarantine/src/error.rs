//! Error types for the encrypted quarantine vault and SQLite persistence layer (`av-quarantine`).

use std::path::PathBuf;

use thiserror::Error;

/// Convenience result alias for all `av-quarantine` operations.
pub type QuarantineResult<T> = Result<T, QuarantineError>;

/// Errors returned during quarantine encryption, SQLite persistence, restoration,
/// or secure deletion.
#[derive(Debug, Error)]
pub enum QuarantineError {
    /// Filesystem I/O failure on a vault blob, key file, or target path.
    #[error("I/O error{}: {source}", path.as_ref().map(|p| format!(" on '{}'", p.display())).unwrap_or_default())]
    Io {
        /// Optional path associated with the failing I/O call.
        path: Option<PathBuf>,
        /// Underlying OS error.
        #[source]
        source: std::io::Error,
    },

    /// SQLite database operation failure.
    #[error("SQLite database error: {0}")]
    Database(#[from] rusqlite::Error),

    /// AEAD ChaCha20-Poly1305 encryption, decryption, or authentication failure.
    #[error("cryptographic error: {0}")]
    Crypto(String),

    /// Requested quarantine entry identifier was not found in the catalog.
    #[error("quarantine entry not found: '{0}'")]
    NotFound(String),

    /// Entry is in a lifecycle state that forbids the requested action (e.g., already restored).
    #[error("quarantine entry '{id}' is in state '{actual}', expected '{expected}'")]
    InvalidState {
        /// Quarantine entry UUID.
        id: String,
        /// Expected lifecycle state.
        expected: String,
        /// Actual lifecycle state stored in SQLite.
        actual: String,
    },

    /// Restoration destination already exists and `force` overwrite was not enabled.
    #[error("restore destination already exists (use force to overwrite): '{}'", .0.display())]
    DestinationExists(PathBuf),

    /// Post-decryption SHA-256 verification failed to match catalog metadata.
    #[error(
        "integrity mismatch restoring '{id}': expected sha256={expected_sha256}, actual={actual_sha256}"
    )]
    IntegrityMismatch {
        /// Quarantine entry UUID.
        id: String,
        /// Expected SHA-256 digest stored when quarantined.
        expected_sha256: String,
        /// Observed SHA-256 digest after AEAD decryption.
        actual_sha256: String,
    },

    /// Master encryption key file is corrupted or has an invalid byte length.
    #[error("invalid vault master key: {0}")]
    InvalidKey(String),

    /// Caller supplied an invalid hash digest, algorithm, classification, or import row.
    #[error("invalid input: {0}")]
    InvalidInput(String),

    /// JSON serialization error when persisting structured telemetry records.
    #[error("JSON serialization error: {0}")]
    Serialization(#[from] serde_json::Error),

    /// Internal mutex guarding the SQLite connection was poisoned.
    #[error("internal database lock poisoned")]
    LockPoisoned,

    /// SQLite catalog schema version is newer than this binary supports (refuses unsafe downgrade).
    #[error(
        "unsupported SQLite catalog schema version {found} (this binary supports up to version {supported})"
    )]
    SchemaVersionUnsupported {
        /// Schema version stored in SQLite `PRAGMA user_version`.
        found: u32,
        /// Highest schema version understood by this build.
        supported: u32,
    },

    /// Error propagated from `av-core` hashing/scanning routines.
    #[error("engine error: {0}")]
    Core(#[from] av_core::EngineError),
}

impl QuarantineError {
    /// Creates a [`QuarantineError::Io`] attached to a filesystem path.
    ///
    /// Complexity: $O(1)$ time and $O(|path|)$ space.
    pub fn io_with_path(path: impl Into<PathBuf>, source: std::io::Error) -> Self {
        Self::Io {
            path: Some(path.into()),
            source,
        }
    }
}
