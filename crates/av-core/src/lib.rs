//! `av-core`: Stateless, zero-trust antivirus scanning engine for Aegis EDR.
//!
//! # Architectural Guarantees
//! - **Stateless & Modular:** Performs pure analysis without owning persistent database
//!   state or OS-specific real-time hooks.
//! - **Zero-Trust Parsing:** Hostile, corrupted, or truncated inputs never trigger panics;
//!   every fallible path returns [`EngineError`].
//! - **Defense in Depth:** Evaluates artifacts across 4 layers:
//!   1. Single-pass `SHA-256` / `BLAKE3` + Shannon entropy and Layer 1 hash reputation lookup.
//!   2. Native Rust `yara-x` signature scanning with `Ed25519`-verified incremental updates.
//!   3. Zero-trust `ELF`/`PE`/`Mach-O` structural inspection via `goblin`, PE Authenticode
//!      X.509 certificate verification, obfuscated script analysis, and bounded recursive
//!      archive extraction (`ZIP`, `TAR`, `GZ`, `XZ`, `BZ2`, `7z`, depth capped at [`MAX_ARCHIVE_DEPTH`]).
//!   4. Weighted heuristic scoring producing [`Verdict::Clean`], [`Verdict::Suspicious`],
//!      or [`Verdict::Malicious`], accelerated by an optional LRU [`VerdictCache`].

/// Semantic Version string of the stabilized `av-core` public API (`1.x` LTS).
pub const CORE_API_VERSION: &str = env!("CARGO_PKG_VERSION");

pub mod archive;
pub mod binary;
pub mod cache;
pub mod diagnostics;
pub mod error;
pub mod feed;
pub mod hashing;
pub mod pipeline;
pub mod reputation;
pub mod scripts;
pub mod signature;
pub mod yara;

pub use archive::{
    ArchiveExtractionResult, ArchiveKind, ArchiveLimits, ExtractedEntry, MAX_ARCHIVE_DEPTH,
    detect_archive_kind, extract_recursive,
};
pub use binary::{
    BinaryAnomaly, BinaryAnomalyKind, BinaryFormat, BinaryReport, HIGH_CODE_ENTROPY_THRESHOLD,
    SectionSummary, inspect_binary,
};
pub use cache::{CacheStats, DEFAULT_CACHE_CAPACITY, FileFingerprint, VerdictCache};
pub use diagnostics::{DiagnosticCheck, SelfTestReport, run_core_self_checks, run_core_self_test};
pub use error::{EngineError, EngineResult};
pub use feed::{
    FEED_SCHEMA_VERSION, FeedKeyPair, MANIFEST_FILENAME, RuleFileDigest, RuleUpdateSummary,
    SignedRuleManifest, apply_verified_rules_update, generate_feed_keypair, sign_rules_bundle,
    verify_rules_bundle,
};
pub use hashing::{FileMetrics, SinglePassAnalyzer, shannon_entropy};
pub use pipeline::{
    DirectoryScanSummary, Indicator, IndicatorSource, REPORT_SCHEMA_VERSION, ScanConfig,
    ScanEngine, ScanFileError, ScanReport, Verdict,
};
pub use reputation::{HashReputation, HashReputationLookup, InMemoryHashStore, NoopHashStore};
pub use scripts::{ScriptAnomalyKind, ScriptIndicator, ScriptReport, inspect_script};
pub use signature::{
    CertificateSummary, DigitalSignatureInfo, InMemoryTrustedSigners, NoopTrustedSigners,
    TrustedSignerLookup, inspect_pe_authenticode,
};
pub use yara::{RuleSeverity, YaraEngine, YaraMatch};
