//! Error types for the stateless antivirus scanning engine (`av-core`).

use std::path::PathBuf;
use thiserror::Error;

/// Convenience result alias for all `av-core` fallible operations.
pub type EngineResult<T> = Result<T, EngineError>;

/// Errors produced by `av-core` during rule compilation, hashing, parsing,
/// archive extraction, or file scanning.
///
/// All analysis code paths in `av-core` return [`EngineError`] instead of
/// panicking, satisfying the Zero-Trust Parsing contract for hostile inputs.
#[derive(Debug, Error)]
pub enum EngineError {
    /// Underlying filesystem or stream I/O failure.
    #[error("I/O error{}: {source}", path.as_ref().map(|p| format!(" on '{}'", p.display())).unwrap_or_default())]
    Io {
        /// Optional path associated with the failing I/O operation.
        path: Option<PathBuf>,
        /// Underlying OS error.
        #[source]
        source: std::io::Error,
    },

    /// Failed to compile one or more YARA-X rules.
    #[error("YARA-X rule compilation failed: {0}")]
    YaraCompile(String),

    /// Failed while scanning a buffer with compiled YARA-X rules.
    #[error("YARA-X scan failed: {0}")]
    YaraScan(String),

    /// Failed to parse or inspect a binary executable header.
    #[error("binary parsing failed ({format}): {reason}")]
    BinaryParse {
        /// Binary container format (e.g., `ELF`, `PE`).
        format: String,
        /// Human-readable reason describing the structural error.
        reason: String,
    },

    /// Failed while inspecting or extracting a compressed archive.
    #[error("archive processing failed ({archive_type}): {reason}")]
    ArchiveError {
        /// Archive format (e.g., `zip`, `tar`, `tar.gz`).
        archive_type: String,
        /// Description of the failure.
        reason: String,
    },

    /// A configured anti-DoS safety limit (file size, extraction size, or nesting depth) was exceeded.
    #[error("resource limit exceeded for {resource}: limit={limit}, actual={actual}")]
    ResourceLimitExceeded {
        /// Name of the bounded resource (e.g., `max_file_size`, `archive_depth`).
        resource: String,
        /// Configured inclusive upper bound.
        limit: u64,
        /// Observed value that breached the limit.
        actual: u64,
    },

    /// Invalid engine or pipeline configuration parameter.
    #[error("invalid engine configuration: {0}")]
    InvalidConfiguration(String),

    /// Failed while querying a Layer 1 hash reputation backend.
    #[error("hash reputation lookup failed: {0}")]
    ReputationLookup(String),

    /// Cryptographic signature or integrity verification failed on a rule feed bundle.
    #[error("rule feed signature verification failed: {0}")]
    SignatureVerification(String),
}

impl EngineError {
    /// Creates an [`EngineError::Io`] attached to a specific filesystem path.
    ///
    /// Complexity: $O(1)$ time and $O(|path|)$ space.
    pub fn io_with_path(path: impl Into<PathBuf>, source: std::io::Error) -> Self {
        Self::Io {
            path: Some(path.into()),
            source,
        }
    }

    /// Creates an [`EngineError::Io`] without an associated filesystem path.
    ///
    /// Complexity: $O(1)$ time and $O(1)$ space.
    pub fn io(source: std::io::Error) -> Self {
        Self::Io { path: None, source }
    }
}
