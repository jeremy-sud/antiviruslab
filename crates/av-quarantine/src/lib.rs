//! `av-quarantine`: Encrypted AEAD quarantine vault and SQLite WAL persistence for Aegis EDR.
//!
//! Provides:
//! - Authenticated encryption (`ChaCha20-Poly1305`) with per-artifact random 96-bit nonces,
//!   metadata-bound AAD, and zeroized 256-bit key handling.
//! - Crash-safe SQLite WAL catalog (`rusqlite` bundled) for quarantine entries, Layer 1
//!   hash reputation allowlist/blocklist lookups, and scan telemetry logging.
//! - Controlled restoration with SHA-256 verification and overwrite protection, plus
//!   zero-overwrite secure deletion.

/// Semantic Version string of the stabilized `av-quarantine` public API (`1.x` LTS).
pub const QUARANTINE_API_VERSION: &str = env!("CARGO_PKG_VERSION");

pub mod acl;
pub mod crypto;
pub mod error;
pub mod manager;
pub mod store;

pub use acl::{
    VaultAclMode, WINDOWS_ADMINISTRATORS_SID, WINDOWS_SYSTEM_SID, active_vault_acl_mode,
    build_ntfs_owner_only_icacls_args, enforce_restricted_dir_acl, enforce_restricted_file_acl,
    resolve_windows_icacls_path, sanitize_windows_principal,
};

pub use crypto::{
    EncryptedBlob, MASTER_KEY_LEN, NONCE_LEN, VaultKey, build_aad, decode_nonce_hex, decrypt_blob,
    encrypt_blob,
};
pub use error::{QuarantineError, QuarantineResult};
pub use manager::{
    BLOBS_SUBDIR, CATALOG_DB_FILENAME, FORENSIC_BUNDLE_MAGIC, FORENSIC_SCHEMA_VERSION,
    ForensicBundle, ForensicExportSummary, MASTER_KEY_FILENAME, QuarantineManager, RestoreResult,
    StorageCompactionSummary,
};
pub use store::{
    CURRENT_SQLITE_SCHEMA_VERSION, EdrAlertRecord, HashImportRow, HashImportSummary,
    HashReputationEntry, QuarantineRecord, QuarantineStatus, QuarantineStore,
    SchemaMigrationRecord, TelemetryEvent, TrustedSignerEntry, parse_reputation_csv,
    parse_reputation_json, validate_reputation_fields, validate_sha256_hex,
};
