//! `av-core`: Stateless, zero-trust antivirus scanning engine for Aegis EDR.
//!
//! # Architectural Guarantees
//! - **Stateless & Modular:** Performs pure analysis without owning persistent database
//!   state or OS-specific real-time hooks.
//! - **Zero-Trust Parsing:** Hostile, corrupted, or truncated inputs never trigger panics;
//!   every fallible path returns [`EngineError`].
//! - **Defense in Depth:** Evaluates artifacts across 4 layers:
//!   1. Single-pass `SHA-256` / `BLAKE3` + Shannon entropy and Layer 1 hash reputation lookup.
//!   2. Native Rust `yara-x` signature scanning.
//!   3. Zero-trust `ELF`/`PE` structural inspection via `goblin` plus bounded recursive
//!      archive extraction (depth capped at [`MAX_ARCHIVE_DEPTH`]).
//!   4. Weighted heuristic scoring producing [`Verdict::Clean`], [`Verdict::Suspicious`],
//!      or [`Verdict::Malicious`].

pub mod archive;
pub mod binary;
pub mod error;
pub mod hashing;
pub mod pipeline;
pub mod reputation;
pub mod yara;

pub use archive::{
    ArchiveExtractionResult, ArchiveKind, ArchiveLimits, ExtractedEntry, MAX_ARCHIVE_DEPTH,
    detect_archive_kind, extract_recursive,
};
pub use binary::{
    BinaryAnomaly, BinaryAnomalyKind, BinaryFormat, BinaryReport, HIGH_CODE_ENTROPY_THRESHOLD,
    SectionSummary, inspect_binary,
};
pub use error::{EngineError, EngineResult};
pub use hashing::{FileMetrics, SinglePassAnalyzer, shannon_entropy};
pub use pipeline::{
    DirectoryScanSummary, Indicator, IndicatorSource, ScanConfig, ScanEngine, ScanFileError,
    ScanReport, Verdict,
};
pub use reputation::{HashReputation, HashReputationLookup, InMemoryHashStore, NoopHashStore};
pub use yara::{RuleSeverity, YaraEngine, YaraMatch};
