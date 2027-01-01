//! High-level quarantine lifecycle manager: isolate, list, restore, and securely erase threats.
//!
//! Layout inside a vault directory (`<vault_dir>/`):
//! - `catalog.db`: SQLite WAL database holding metadata, Layer 1 hash reputation, and telemetry.
//! - `master.key`: Owner-only (`0o600`) 256-bit ChaCha20-Poly1305 master key.
//! - `blobs/<uuid>.qbin`: AEAD-encrypted isolated samples (`0o600`).

use std::fs::{self, OpenOptions};
use std::io::{Seek, SeekFrom, Write};
use std::path::{Path, PathBuf};
use std::sync::Arc;

use av_core::{DiagnosticCheck, ScanReport, SinglePassAnalyzer};
use chrono::Utc;
use serde::{Deserialize, Serialize};
use tracing::{info, warn};
use uuid::Uuid;

use crate::crypto::{
    NONCE_LEN, VaultKey, build_aad, decode_nonce_hex, decrypt_blob, encrypt_blob,
    write_restricted_file,
};
use crate::error::{QuarantineError, QuarantineResult};
use crate::store::{
    EdrAlertRecord, QuarantineRecord, QuarantineStatus, QuarantineStore, TelemetryEvent,
    TrustedSignerEntry,
};

/// Magic 8-byte file header identifying an AEAD-encrypted Aegis forensic bundle.
pub const FORENSIC_BUNDLE_MAGIC: &[u8; 8] = b"AEGISFR1";

/// Schema version embedded inside [`ForensicBundle`] JSON payloads.
pub const FORENSIC_SCHEMA_VERSION: u32 = 1;

/// Domain-separated AEAD AAD binding encrypted forensic bundles.
const FORENSIC_BUNDLE_AAD: &[u8] = b"aegis-edr-forensic-bundle-v1";

/// Complete incident-response forensic snapshot serialized inside an encrypted bundle.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ForensicBundle {
    /// Forensic bundle schema version (`1`).
    pub schema_version: u32,
    /// RFC 3339 UTC timestamp when the bundle was exported.
    pub exported_at: String,
    /// Vault directory path from which this snapshot originated.
    pub vault_dir: String,
    /// Quarantine catalog entries (all lifecycle states).
    pub quarantine_entries: Vec<QuarantineRecord>,
    /// Recent scan telemetry audit events.
    pub scan_telemetry: Vec<TelemetryEvent>,
    /// Recent behavioral EDR correlation alerts.
    pub edr_alerts: Vec<EdrAlertRecord>,
    /// Registered trusted X.509 publisher signers.
    pub trusted_signers: Vec<TrustedSignerEntry>,
}

/// Summary returned after exporting an AEAD-encrypted forensic package to disk.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ForensicExportSummary {
    /// Output filesystem path written with `0o600` permissions.
    pub output_path: PathBuf,
    /// Lowercase hex `SHA-256` digest of the encrypted on-disk bundle.
    pub ciphertext_sha256: String,
    /// On-disk byte length of the encrypted bundle.
    pub ciphertext_bytes: u64,
    /// Number of quarantine catalog records included.
    pub quarantine_entries: usize,
    /// Number of scan telemetry records included.
    pub scan_telemetry: usize,
    /// Number of behavioral EDR alerts included.
    pub edr_alerts: usize,
    /// RFC 3339 UTC export timestamp.
    pub exported_at: String,
}

/// Summary returned after compacting SQLite WAL history and reclaiming disk space.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct StorageCompactionSummary {
    /// Number of old scan telemetry rows removed.
    pub telemetry_pruned: usize,
    /// Number of old behavioral EDR alert rows removed.
    pub alerts_pruned: usize,
    /// Number of archived (`restored`/`deleted`) quarantine rows removed.
    pub archived_quarantine_pruned: usize,
    /// Total vault disk footprint in bytes before compaction.
    pub vault_bytes_before: u64,
    /// Total vault disk footprint in bytes after compaction.
    pub vault_bytes_after: u64,
}

/// Default filename for the SQLite WAL catalog database inside the vault root.
pub const CATALOG_DB_FILENAME: &str = "catalog.db";

/// Default filename for the 256-bit AEAD master key inside the vault root.
pub const MASTER_KEY_FILENAME: &str = "master.key";

/// Subdirectory holding encrypted `.qbin` artifacts inside the vault root.
pub const BLOBS_SUBDIR: &str = "blobs";

/// Result returned when an isolated artifact is verified and restored back to disk.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RestoreResult {
    /// Quarantine entry UUID that was restored.
    pub id: String,
    /// Destination filesystem path written during restoration.
    pub restored_path: PathBuf,
    /// Verified lowercase hex `SHA-256` digest of the restored file.
    pub sha256: String,
    /// Restored byte length.
    pub file_size: u64,
    /// RFC 3339 UTC restoration timestamp.
    pub restored_at: String,
}

/// Coordinates encrypted file isolation (`ChaCha20-Poly1305`) with crash-safe SQLite WAL cataloging.
pub struct QuarantineManager {
    vault_dir: PathBuf,
    blobs_dir: PathBuf,
    db_path: PathBuf,
    key: VaultKey,
    store: QuarantineStore,
}

impl QuarantineManager {
    /// Opens or initializes a quarantine vault at `vault_dir`.
    ///
    /// Creates `vault_dir/blobs/`, initializes `catalog.db` in SQLite WAL mode, and
    /// loads or generates `master.key` with owner-only permissions.
    ///
    /// Complexity: $O(1)$ amortized initialization time.
    pub fn open(vault_dir: &Path) -> QuarantineResult<Self> {
        let blobs_dir = vault_dir.join(BLOBS_SUBDIR);
        fs::create_dir_all(&blobs_dir)
            .map_err(|err| QuarantineError::io_with_path(&blobs_dir, err))?;
        crate::acl::enforce_restricted_dir_acl(vault_dir)?;
        crate::acl::enforce_restricted_dir_acl(&blobs_dir)?;

        let key_path = vault_dir.join(MASTER_KEY_FILENAME);
        let key = VaultKey::load_or_create(&key_path)?;

        let db_path = vault_dir.join(CATALOG_DB_FILENAME);
        let store = QuarantineStore::open(&db_path)?;

        Ok(Self {
            vault_dir: vault_dir.to_path_buf(),
            blobs_dir,
            db_path,
            key,
            store,
        })
    }

    /// Returns the root directory of this quarantine vault.
    ///
    /// Complexity: $O(1)$ time and space.
    pub fn vault_dir(&self) -> &Path {
        &self.vault_dir
    }

    /// Opens an independent SQLite WAL handle bound to this vault's `catalog.db`
    /// that implements [`av_core::HashReputationLookup`] for Layer 1 scanning.
    ///
    /// Complexity: $O(1)$ time and space.
    pub fn reputation_store(&self) -> QuarantineResult<Arc<QuarantineStore>> {
        let handle = QuarantineStore::open(&self.db_path)?;
        Ok(Arc::new(handle))
    }

    /// Isolates `source_path` into the encrypted vault, registers its metadata in SQLite,
    /// and removes the original file only after the encrypted blob and DB row are safely persisted.
    ///
    /// Complexity: $O(|file|)$ time and space for reading, single-pass hashing, and AEAD encryption.
    pub fn quarantine_file(
        &self,
        source_path: &Path,
        report: Option<&ScanReport>,
        threat_override: Option<&str>,
    ) -> QuarantineResult<QuarantineRecord> {
        let plaintext =
            fs::read(source_path).map_err(|err| QuarantineError::io_with_path(source_path, err))?;
        let metrics = SinglePassAnalyzer::analyze_bytes(&plaintext);

        let id = Uuid::new_v4().to_string();
        let vault_filename = format!("{id}.qbin");
        let blob_path = self.blobs_dir.join(&vault_filename);

        let aad = build_aad(&id, &metrics.sha256);
        let encrypted = encrypt_blob(&self.key, &plaintext, &aad)?;
        write_restricted_file(&blob_path, &encrypted.ciphertext)?;

        let original_path = fs::canonicalize(source_path)
            .unwrap_or_else(|_| source_path.to_path_buf())
            .display()
            .to_string();

        let (verdict, threat_name, score) = match report {
            Some(rep) => (
                rep.verdict.to_string(),
                threat_override
                    .map(ToString::to_string)
                    .unwrap_or_else(|| rep.primary_threat_name()),
                rep.score,
            ),
            None => (
                "manual".to_string(),
                threat_override.unwrap_or("ManualQuarantine").to_string(),
                100,
            ),
        };

        let record = QuarantineRecord {
            id: id.clone(),
            original_path: original_path.clone(),
            vault_filename,
            sha256: metrics.sha256,
            blake3: metrics.blake3,
            file_size: metrics.size_bytes,
            verdict,
            threat_name,
            score,
            nonce_hex: hex::encode(encrypted.nonce),
            status: QuarantineStatus::Quarantined,
            quarantined_at: Utc::now().to_rfc3339(),
            restored_at: None,
            restored_path: None,
        };

        if let Err(err) = self.store.insert_record(&record) {
            // Roll back encrypted blob if catalog insertion fails.
            let _ = fs::remove_file(&blob_path);
            return Err(err);
        }

        if let Err(err) = fs::remove_file(source_path) {
            // Roll back blob and mark deleted if removing original file fails (e.g., permission denied).
            let _ = overwrite_and_unlink(&blob_path);
            let _ = self.store.mark_deleted(&id);
            return Err(QuarantineError::io_with_path(source_path, err));
        }

        info!(
            quarantine_id = %record.id,
            original_path = %record.original_path,
            threat = %record.threat_name,
            sha256 = %record.sha256,
            "file isolated into encrypted quarantine vault"
        );

        Ok(record)
    }

    /// Lists quarantine catalog entries ordered newest-first.
    ///
    /// Pass `include_all = false` to list only currently isolated samples.
    ///
    /// Complexity: $O(N \log N)$ where $N$ is the number of catalog entries.
    pub fn list(&self, include_all: bool) -> QuarantineResult<Vec<QuarantineRecord>> {
        self.store.list_records(include_all)
    }

    /// Retrieves a single quarantine record by UUID.
    ///
    /// Complexity: $O(\log N)$ primary-key lookup.
    pub fn get(&self, id: &str) -> QuarantineResult<QuarantineRecord> {
        self.store.get_record(id)
    }

    /// Decrypts, authenticates (AEAD + SHA-256), and restores an isolated sample to
    /// `destination` (or its `original_path` when `destination` is `None`).
    ///
    /// Refuses to overwrite an existing file at the destination unless `force == true`.
    ///
    /// Complexity: $O(|file|)$ time and space.
    pub fn restore(
        &self,
        id: &str,
        destination: Option<&Path>,
        force: bool,
    ) -> QuarantineResult<RestoreResult> {
        let record = self.store.get_record(id)?;
        if record.status != QuarantineStatus::Quarantined {
            return Err(QuarantineError::InvalidState {
                id: record.id,
                expected: QuarantineStatus::Quarantined.to_string(),
                actual: record.status.to_string(),
            });
        }

        let target_path = destination
            .map(Path::to_path_buf)
            .unwrap_or_else(|| PathBuf::from(&record.original_path));

        if target_path.exists() && !force {
            return Err(QuarantineError::DestinationExists(target_path));
        }

        let blob_path = safe_blob_path(&self.blobs_dir, &record.vault_filename)?;
        let ciphertext =
            fs::read(&blob_path).map_err(|err| QuarantineError::io_with_path(&blob_path, err))?;
        let nonce = decode_nonce_hex(&record.nonce_hex)?;
        let aad = build_aad(&record.id, &record.sha256);

        let plaintext = decrypt_blob(&self.key, &nonce, &ciphertext, &aad)?;
        let restored_metrics = SinglePassAnalyzer::analyze_bytes(&plaintext);
        if restored_metrics.sha256 != record.sha256 {
            return Err(QuarantineError::IntegrityMismatch {
                id: record.id,
                expected_sha256: record.sha256,
                actual_sha256: restored_metrics.sha256,
            });
        }

        if let Some(parent) = target_path.parent()
            && !parent.as_os_str().is_empty()
        {
            fs::create_dir_all(parent).map_err(|err| QuarantineError::io_with_path(parent, err))?;
        }

        // Atomic O_CREAT|O_EXCL (`create_new`) when `force == false` eliminates TOCTOU races
        // and prevents following an attacker-planted symlink at the restore destination.
        let mut out = if force {
            OpenOptions::new()
                .write(true)
                .create(true)
                .truncate(true)
                .open(&target_path)
                .map_err(|err| QuarantineError::io_with_path(&target_path, err))?
        } else {
            OpenOptions::new()
                .write(true)
                .create_new(true)
                .open(&target_path)
                .map_err(|err| {
                    if err.kind() == std::io::ErrorKind::AlreadyExists {
                        QuarantineError::DestinationExists(target_path.clone())
                    } else {
                        QuarantineError::io_with_path(&target_path, err)
                    }
                })?
        };
        out.write_all(&plaintext)
            .map_err(|err| QuarantineError::io_with_path(&target_path, err))?;
        out.sync_all()
            .map_err(|err| QuarantineError::io_with_path(&target_path, err))?;

        let restored_at = Utc::now().to_rfc3339();
        let target_str = target_path.display().to_string();
        self.store
            .mark_restored(&record.id, &restored_at, &target_str)?;

        if let Err(err) = overwrite_and_unlink(&blob_path) {
            warn!(
                quarantine_id = %record.id,
                blob = %blob_path.display(),
                error = %err,
                "failed scrubbing encrypted blob after restore"
            );
        }

        info!(
            quarantine_id = %record.id,
            restored_path = %target_path.display(),
            "quarantined file verified and restored"
        );

        Ok(RestoreResult {
            id: record.id,
            restored_path: target_path,
            sha256: record.sha256,
            file_size: record.file_size,
            restored_at,
        })
    }

    /// Permanently erases a quarantined sample by zero-overwriting its encrypted blob,
    /// syncing to disk, unlinking the file, and transitioning its SQLite status to `deleted`.
    ///
    /// Complexity: $O(|blob|)$ time and $O(1)$ auxiliary space.
    pub fn secure_delete(&self, id: &str) -> QuarantineResult<()> {
        let record = self.store.get_record(id)?;
        let blob_path = safe_blob_path(&self.blobs_dir, &record.vault_filename)?;
        if blob_path.exists() {
            overwrite_and_unlink(&blob_path)?;
        }
        self.store.mark_deleted(&record.id)?;

        info!(quarantine_id = %record.id, "quarantined artifact securely erased");
        Ok(())
    }

    /// Records a structured scan report into the vault's SQLite telemetry table.
    ///
    /// Complexity: $O(\log N)$ time.
    pub fn record_telemetry(&self, report: &ScanReport) -> QuarantineResult<()> {
        self.store.record_telemetry(report)
    }

    /// Retrieves the most recent scan telemetry events from SQLite.
    ///
    /// Complexity: $O(limit \cdot \log N)$.
    pub fn recent_telemetry(&self, limit: usize) -> QuarantineResult<Vec<TelemetryEvent>> {
        self.store.recent_telemetry(limit)
    }

    /// Queries scan telemetry with optional `verdict` and `sha256` filters.
    ///
    /// Complexity: $O(N)$ worst-case bounded by `limit`.
    pub fn query_telemetry(
        &self,
        limit: usize,
        verdict: Option<&str>,
        sha256: Option<&str>,
    ) -> QuarantineResult<Vec<TelemetryEvent>> {
        self.store.query_telemetry(limit, verdict, sha256)
    }

    /// Persists a behavioral [`EdrAlertRecord`] into the SQLite WAL catalog.
    ///
    /// Complexity: $O(\log N)$ time.
    pub fn record_edr_alert(&self, alert: &EdrAlertRecord) -> QuarantineResult<()> {
        self.store.record_edr_alert(alert)
    }

    /// Queries behavioral EDR alerts with optional `severity` and `rule_id` filters.
    ///
    /// Complexity: $O(N)$ worst-case bounded by `limit`.
    pub fn query_edr_alerts(
        &self,
        limit: usize,
        severity: Option<&str>,
        rule_id: Option<&str>,
    ) -> QuarantineResult<Vec<EdrAlertRecord>> {
        self.store.query_edr_alerts(limit, severity, rule_id)
    }

    /// Exports an AEAD-encrypted (`ChaCha20-Poly1305`) forensic package containing quarantine
    /// metadata, recent scan telemetry, EDR behavioral alerts, and trusted signers.
    ///
    /// On-disk envelope: `AEGISFR1 (8 B) || nonce (12 B) || ciphertext+tag` with `0o600` permissions.
    ///
    /// Complexity: $O(N)$ serialization and encryption time.
    pub fn export_forensic_bundle(
        &self,
        output_path: &Path,
        limit: usize,
    ) -> QuarantineResult<ForensicExportSummary> {
        let exported_at = Utc::now().to_rfc3339();
        let quarantine_entries = self.store.list_records(true)?;
        let scan_telemetry = self.store.query_telemetry(limit, None, None)?;
        let edr_alerts = self.store.query_edr_alerts(limit, None, None)?;
        let trusted_signers = self.store.list_trusted_signers()?;

        let bundle = ForensicBundle {
            schema_version: FORENSIC_SCHEMA_VERSION,
            exported_at: exported_at.clone(),
            vault_dir: self.vault_dir.display().to_string(),
            quarantine_entries,
            scan_telemetry,
            edr_alerts,
            trusted_signers,
        };

        let plaintext = serde_json::to_vec_pretty(&bundle)?;
        let encrypted = encrypt_blob(&self.key, &plaintext, FORENSIC_BUNDLE_AAD)?;

        let mut envelope = Vec::with_capacity(
            FORENSIC_BUNDLE_MAGIC.len() + NONCE_LEN + encrypted.ciphertext.len(),
        );
        envelope.extend_from_slice(FORENSIC_BUNDLE_MAGIC);
        envelope.extend_from_slice(&encrypted.nonce);
        envelope.extend_from_slice(&encrypted.ciphertext);

        if let Some(parent) = output_path.parent()
            && !parent.as_os_str().is_empty()
        {
            fs::create_dir_all(parent).map_err(|err| QuarantineError::io_with_path(parent, err))?;
        }
        write_restricted_file(output_path, &envelope)?;

        let metrics = SinglePassAnalyzer::analyze_bytes(&envelope);
        Ok(ForensicExportSummary {
            output_path: output_path.to_path_buf(),
            ciphertext_sha256: metrics.sha256,
            ciphertext_bytes: metrics.size_bytes,
            quarantine_entries: bundle.quarantine_entries.len(),
            scan_telemetry: bundle.scan_telemetry.len(),
            edr_alerts: bundle.edr_alerts.len(),
            exported_at,
        })
    }

    /// Decrypts, authenticates (`ChaCha20-Poly1305`), and parses an encrypted forensic package.
    ///
    /// Complexity: $O(|file|)$ time and space.
    pub fn decrypt_forensic_bundle(&self, bundle_path: &Path) -> QuarantineResult<ForensicBundle> {
        let envelope =
            fs::read(bundle_path).map_err(|err| QuarantineError::io_with_path(bundle_path, err))?;
        let header_len = FORENSIC_BUNDLE_MAGIC.len() + NONCE_LEN;
        if envelope.len() <= header_len
            || &envelope[..FORENSIC_BUNDLE_MAGIC.len()] != FORENSIC_BUNDLE_MAGIC
        {
            return Err(QuarantineError::Crypto(
                "invalid or truncated Aegis forensic bundle header".to_string(),
            ));
        }
        let nonce: [u8; NONCE_LEN] = envelope[FORENSIC_BUNDLE_MAGIC.len()..header_len]
            .try_into()
            .map_err(|_| QuarantineError::Crypto("invalid forensic bundle nonce".to_string()))?;
        let ciphertext = &envelope[header_len..];
        let plaintext = decrypt_blob(&self.key, &nonce, ciphertext, FORENSIC_BUNDLE_AAD)?;
        let bundle: ForensicBundle = serde_json::from_slice(&plaintext)?;
        Ok(bundle)
    }

    /// Exposes a reference to the underlying [`QuarantineStore`] for hash reputation updates.
    ///
    /// Complexity: $O(1)$ time and space.
    pub const fn store(&self) -> &QuarantineStore {
        &self.store
    }

    /// Runs 4 zero-side-effect health checks against the quarantine vault (SQLite WAL mode,
    /// schema migration version, in-memory ChaCha20-Poly1305 round-trip + tamper rejection,
    /// and vault directory ACL hardening).
    ///
    /// Complexity: $O(1)$ time and space.
    pub fn run_vault_self_checks(&self) -> Vec<DiagnosticCheck> {
        let mut checks = Vec::with_capacity(4);

        // 1. SQLite WAL mode
        let wal_check = match self.store.journal_mode() {
            Ok(mode) => DiagnosticCheck {
                id: "sqlite_wal_mode".to_string(),
                title: "Base de datos local en modo seguro WAL".to_string(),
                passed: mode.eq_ignore_ascii_case("wal"),
                detail: format!("journal_mode={mode}"),
            },
            Err(err) => DiagnosticCheck {
                id: "sqlite_wal_mode".to_string(),
                title: "Base de datos local en modo seguro WAL".to_string(),
                passed: false,
                detail: err.to_string(),
            },
        };
        checks.push(wal_check);

        // 2. SQLite schema migration version
        let schema_check = match self.store.schema_version() {
            Ok(ver) => DiagnosticCheck {
                id: "sqlite_schema_version".to_string(),
                title: "Esquema y migraciones SQLite actualizados".to_string(),
                passed: ver == crate::store::CURRENT_SQLITE_SCHEMA_VERSION,
                detail: format!(
                    "versión={ver} (esperada {})",
                    crate::store::CURRENT_SQLITE_SCHEMA_VERSION
                ),
            },
            Err(err) => DiagnosticCheck {
                id: "sqlite_schema_version".to_string(),
                title: "Esquema y migraciones SQLite actualizados".to_string(),
                passed: false,
                detail: err.to_string(),
            },
        };
        checks.push(schema_check);

        // 3. In-memory ChaCha20-Poly1305 AEAD encryption, decryption, and 1-bit tamper rejection
        let probe_aad = build_aad("selftest-uuid", "00000000");
        let probe_plain = b"Aegis AEAD vault self-diagnostic probe";
        let aead_check = match encrypt_blob(&self.key, probe_plain, &probe_aad) {
            Ok(mut enc) => {
                let roundtrip_ok = decrypt_blob(&self.key, &enc.nonce, &enc.ciphertext, &probe_aad)
                    .is_ok_and(|pt| pt.as_slice() == probe_plain);
                if let Some(first) = enc.ciphertext.first_mut() {
                    *first ^= 0x01;
                }
                let tamper_rejected =
                    decrypt_blob(&self.key, &enc.nonce, &enc.ciphertext, &probe_aad).is_err();
                DiagnosticCheck {
                    id: "aead_quarantine_crypto".to_string(),
                    title: "Cifrado autenticado de cuarentena (ChaCha20-Poly1305)".to_string(),
                    passed: roundtrip_ok && tamper_rejected,
                    detail: format!(
                        "descifrado={roundtrip_ok}, rechazo_manipulación={tamper_rejected}"
                    ),
                }
            }
            Err(err) => DiagnosticCheck {
                id: "aead_quarantine_crypto".to_string(),
                title: "Cifrado autenticado de cuarentena (ChaCha20-Poly1305)".to_string(),
                passed: false,
                detail: err.to_string(),
            },
        };
        checks.push(aead_check);

        // 4. Vault directory ACL hardening
        let acl_mode = crate::acl::active_vault_acl_mode();
        #[cfg(unix)]
        let (acl_ok, acl_detail) = {
            use std::os::unix::fs::PermissionsExt;
            match fs::metadata(&self.vault_dir) {
                Ok(meta) => {
                    let mode = meta.permissions().mode() & 0o777;
                    (
                        mode == 0o700,
                        format!("modo={acl_mode:?}, permisos=0o{mode:03o}"),
                    )
                }
                Err(err) => (false, err.to_string()),
            }
        };
        #[cfg(not(unix))]
        let (acl_ok, acl_detail) = (self.vault_dir.is_dir(), format!("modo={acl_mode:?}"));

        checks.push(DiagnosticCheck {
            id: "vault_acl_hardening".to_string(),
            title: "Permisos restringidos de la bóveda".to_string(),
            passed: acl_ok,
            detail: acl_detail,
        });

        checks
    }

    /// Computes total on-disk bytes occupied by the vault directory (`catalog.db`, WAL/SHM,
    /// `master.key`, and encrypted `blobs/`).
    ///
    /// Complexity: $O(N)$ over files in `vault_dir`.
    pub fn vault_disk_usage_bytes(&self) -> u64 {
        dir_disk_usage_bytes(&self.vault_dir)
    }

    /// Prunes old telemetry/alerts (and optionally archived quarantine entries) and runs
    /// SQLite WAL truncation + `VACUUM` to keep disk usage minimal.
    ///
    /// Complexity: $O(N)$ over retained database pages and vault entries.
    pub fn compact_storage(
        &self,
        keep_telemetry: usize,
        keep_alerts: usize,
        prune_archived_quarantine: bool,
    ) -> QuarantineResult<StorageCompactionSummary> {
        let vault_bytes_before = self.vault_disk_usage_bytes();
        let (telemetry_pruned, alerts_pruned, archived_quarantine_pruned) = self
            .store
            .compact_history(keep_telemetry, keep_alerts, prune_archived_quarantine)?;
        let vault_bytes_after = self.vault_disk_usage_bytes();
        Ok(StorageCompactionSummary {
            telemetry_pruned,
            alerts_pruned,
            archived_quarantine_pruned,
            vault_bytes_before,
            vault_bytes_after,
        })
    }
}

fn dir_disk_usage_bytes(dir: &Path) -> u64 {
    let Ok(entries) = fs::read_dir(dir) else {
        return 0;
    };
    let mut total = 0u64;
    for entry in entries.flatten() {
        let Ok(meta) = entry.metadata() else {
            continue;
        };
        if meta.is_file() {
            total = total.saturating_add(meta.len());
        } else if meta.is_dir() {
            total = total.saturating_add(dir_disk_usage_bytes(&entry.path()));
        }
    }
    total
}

/// Validates that a catalog `vault_filename` refers strictly to a single `.qbin` file
/// inside `blobs_dir`, defeating SQLite-to-filesystem path traversal attacks (`AUDIT-002`).
fn safe_blob_path(blobs_dir: &Path, vault_filename: &str) -> QuarantineResult<PathBuf> {
    if vault_filename.is_empty()
        || !vault_filename.ends_with(".qbin")
        || vault_filename.contains(['/', '\\', '\0'])
        || vault_filename.contains("..")
    {
        return Err(QuarantineError::InvalidInput(format!(
            "refusing unsafe quarantine blob filename '{vault_filename}'"
        )));
    }
    Ok(blobs_dir.join(vault_filename))
}

/// Overwrites `path` in-place with zero bytes in 64 KiB chunks, calls `sync_all`, and unlinks it.
fn overwrite_and_unlink(path: &Path) -> QuarantineResult<()> {
    let meta = fs::metadata(path).map_err(|err| QuarantineError::io_with_path(path, err))?;
    let mut remaining = meta.len();

    if remaining > 0 {
        let mut file = OpenOptions::new()
            .write(true)
            .open(path)
            .map_err(|err| QuarantineError::io_with_path(path, err))?;
        file.seek(SeekFrom::Start(0))
            .map_err(|err| QuarantineError::io_with_path(path, err))?;

        let zeros = [0u8; 64 * 1024];
        while remaining > 0 {
            let chunk = (remaining as usize).min(zeros.len());
            file.write_all(&zeros[..chunk])
                .map_err(|err| QuarantineError::io_with_path(path, err))?;
            remaining -= chunk as u64;
        }
        file.sync_all()
            .map_err(|err| QuarantineError::io_with_path(path, err))?;
    }

    fs::remove_file(path).map_err(|err| QuarantineError::io_with_path(path, err))?;
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    const EICAR: &[u8] = b"X5O!P%@AP[4\\PZX54(P^)7CC)7}$EICAR-STANDARD-ANTIVIRUS-TEST-FILE!$H+H*";

    #[test]
    fn full_quarantine_list_and_restore_lifecycle() -> Result<(), Box<dyn std::error::Error>> {
        let workdir = tempfile::tempdir()?;
        let vault_dir = workdir.path().join("vault");
        let sample_path = workdir.path().join("eicar.com");
        fs::write(&sample_path, EICAR)?;

        let manager = QuarantineManager::open(&vault_dir)?;
        let record = manager.quarantine_file(&sample_path, None, Some("YARA.EICAR"))?;

        // Original file must be removed and encrypted blob must not contain plaintext EICAR.
        assert!(!sample_path.exists());
        let blob_path = vault_dir.join(BLOBS_SUBDIR).join(&record.vault_filename);
        let blob_bytes = fs::read(&blob_path)?;
        assert!(!blob_bytes.windows(EICAR.len()).any(|w| w == EICAR));

        // Active listing returns the isolated record.
        let active = manager.list(false)?;
        assert_eq!(active.len(), 1);
        assert_eq!(active[0].id, record.id);
        assert_eq!(active[0].status, QuarantineStatus::Quarantined);

        // Restore back to original path and verify exact bytes.
        let restored = manager.restore(&record.id, None, false)?;
        assert_eq!(restored.restored_path, PathBuf::from(&record.original_path));
        assert_eq!(fs::read(&sample_path)?, EICAR);
        assert!(!blob_path.exists());

        // Active list is now empty; full list retains audit history.
        assert!(manager.list(false)?.is_empty());
        let history = manager.list(true)?;
        assert_eq!(history.len(), 1);
        assert_eq!(history[0].status, QuarantineStatus::Restored);

        // Second restore attempt must fail with InvalidState.
        assert!(matches!(
            manager.restore(&record.id, None, true),
            Err(QuarantineError::InvalidState { .. })
        ));
        Ok(())
    }

    #[test]
    fn restore_blocks_tampered_ciphertext_and_existing_target()
    -> Result<(), Box<dyn std::error::Error>> {
        let workdir = tempfile::tempdir()?;
        let vault_dir = workdir.path().join("vault");
        let sample_path = workdir.path().join("suspect.bin");
        fs::write(&sample_path, b"sensitive test payload")?;

        let manager = QuarantineManager::open(&vault_dir)?;
        let record = manager.quarantine_file(&sample_path, None, Some("Test.Payload"))?;

        // Refuse overwrite when destination already exists and force == false.
        let existing_dest = workdir.path().join("existing.bin");
        fs::write(&existing_dest, b"keep me")?;
        assert!(matches!(
            manager.restore(&record.id, Some(&existing_dest), false),
            Err(QuarantineError::DestinationExists(_))
        ));

        // Tamper with ciphertext on disk -> AEAD authentication MUST reject restoration.
        let blob_path = vault_dir.join(BLOBS_SUBDIR).join(&record.vault_filename);
        let mut raw = fs::read(&blob_path)?;
        raw[0] ^= 0xFF;
        fs::write(&blob_path, raw)?;

        assert!(matches!(
            manager.restore(&record.id, Some(&existing_dest), true),
            Err(QuarantineError::Crypto(_))
        ));
        // Existing file untouched because decryption failed before writing.
        assert_eq!(fs::read(&existing_dest)?, b"keep me");
        Ok(())
    }

    #[test]
    fn secure_delete_erases_blob_and_marks_deleted() -> Result<(), Box<dyn std::error::Error>> {
        let workdir = tempfile::tempdir()?;
        let vault_dir = workdir.path().join("vault");
        let sample_path = workdir.path().join("dropper.bin");
        fs::write(&sample_path, b"malicious dropper bytes")?;

        let manager = QuarantineManager::open(&vault_dir)?;
        let record = manager.quarantine_file(&sample_path, None, Some("Dropper.Test"))?;
        let blob_path = vault_dir.join(BLOBS_SUBDIR).join(&record.vault_filename);
        assert!(blob_path.exists());

        manager.secure_delete(&record.id)?;
        assert!(!blob_path.exists());
        assert_eq!(manager.get(&record.id)?.status, QuarantineStatus::Deleted);
        Ok(())
    }

    #[test]
    fn edr_alerts_and_encrypted_forensic_bundle_roundtrip_with_tamper_check()
    -> Result<(), Box<dyn std::error::Error>> {
        let workdir = tempfile::tempdir()?;
        let vault_dir = workdir.path().join("vault");
        let manager = QuarantineManager::open(&vault_dir)?;

        let alert = EdrAlertRecord {
            id: Uuid::new_v4().to_string(),
            rule_id: "EDR_WEBSERVER_SHELL_SPAWN".to_string(),
            title: "Web server spawned interactive shell".to_string(),
            severity: "critical".to_string(),
            score: 90,
            pid: 2048,
            ppid: Some(1024),
            comm: "bash".to_string(),
            parent_comm: Some("nginx".to_string()),
            exe_path: Some("/usr/bin/bash".to_string()),
            cmdline: vec!["bash".to_string(), "-i".to_string()],
            remote_addr: None,
            remote_port: None,
            related_file: None,
            observed_at: Utc::now().to_rfc3339(),
        };
        manager.record_edr_alert(&alert)?;

        let queried = manager.query_edr_alerts(10, Some("critical"), None)?;
        assert_eq!(queried.len(), 1);
        assert_eq!(queried[0].rule_id, "EDR_WEBSERVER_SHELL_SPAWN");

        let bundle_path = workdir.path().join("incident.aegis");
        let summary = manager.export_forensic_bundle(&bundle_path, 50)?;
        assert_eq!(summary.edr_alerts, 1);

        // Plaintext rule ID must not leak inside encrypted bundle.
        let raw_bundle = fs::read(&bundle_path)?;
        assert!(
            !raw_bundle
                .windows(b"EDR_WEBSERVER_SHELL_SPAWN".len())
                .any(|w| w == b"EDR_WEBSERVER_SHELL_SPAWN")
        );

        let decrypted = manager.decrypt_forensic_bundle(&bundle_path)?;
        assert_eq!(decrypted.edr_alerts.len(), 1);
        assert_eq!(decrypted.edr_alerts[0], alert);

        // Tampering ciphertext must fail AEAD authentication.
        let mut tampered = raw_bundle;
        let last = tampered.len() - 1;
        tampered[last] ^= 0x42;
        fs::write(&bundle_path, tampered)?;
        assert!(matches!(
            manager.decrypt_forensic_bundle(&bundle_path),
            Err(QuarantineError::Crypto(_))
        ));
        Ok(())
    }

    #[test]
    fn compact_storage_prunes_history_and_preserves_active_quarantine()
    -> Result<(), Box<dyn std::error::Error>> {
        let workdir = tempfile::tempdir()?;
        let vault_dir = workdir.path().join("vault");
        let manager = QuarantineManager::open(&vault_dir)?;

        let active_sample = workdir.path().join("active.bin");
        let archived_sample = workdir.path().join("archived.bin");
        fs::write(&active_sample, b"active isolated payload")?;
        fs::write(&archived_sample, b"archived payload")?;

        let active_rec = manager.quarantine_file(&active_sample, None, Some("Active.Test"))?;
        let archived_rec =
            manager.quarantine_file(&archived_sample, None, Some("Archived.Test"))?;
        manager.secure_delete(&archived_rec.id)?;

        for i in 0..5 {
            manager.record_edr_alert(&EdrAlertRecord {
                id: format!("alert-compact-{i}"),
                rule_id: "EDR_TEST".to_string(),
                title: "Test alert".to_string(),
                severity: "low".to_string(),
                score: 20,
                pid: 1000 + i,
                ppid: None,
                comm: "sh".to_string(),
                parent_comm: None,
                exe_path: None,
                cmdline: Vec::new(),
                remote_addr: None,
                remote_port: None,
                related_file: None,
                observed_at: format!("2026-12-31T10:00:0{i}Z"),
            })?;
        }

        let summary = manager.compact_storage(1, 2, true)?;
        assert_eq!(summary.alerts_pruned, 3);
        assert_eq!(summary.archived_quarantine_pruned, 1);
        assert!(summary.vault_bytes_after > 0);

        let remaining_alerts = manager.query_edr_alerts(20, None, None)?;
        assert_eq!(remaining_alerts.len(), 2);

        let remaining_q = manager.list(true)?;
        assert_eq!(remaining_q.len(), 1);
        assert_eq!(remaining_q[0].id, active_rec.id);
        Ok(())
    }

    #[test]
    fn audit_rejects_vault_filename_path_traversal_and_toctou_overwrite()
    -> Result<(), Box<dyn std::error::Error>> {
        let workdir = tempfile::tempdir()?;
        let vault_dir = workdir.path().join("vault");
        let manager = QuarantineManager::open(&vault_dir)?;

        // AUDIT-002: Reject any tampered catalog row trying to escape blobs_dir.
        assert!(matches!(
            safe_blob_path(&vault_dir.join(BLOBS_SUBDIR), "../../etc/passwd"),
            Err(QuarantineError::InvalidInput(_))
        ));
        assert!(matches!(
            safe_blob_path(&vault_dir.join(BLOBS_SUBDIR), "..\\escape.qbin"),
            Err(QuarantineError::InvalidInput(_))
        ));
        assert!(safe_blob_path(&vault_dir.join(BLOBS_SUBDIR), "valid-uuid.qbin").is_ok());

        // AUDIT-001: Atomic create_new prevents overwriting existing destination when force=false.
        let sample = workdir.path().join("sample.bin");
        fs::write(&sample, b"quarantined sample bytes")?;
        let rec = manager.quarantine_file(&sample, None, Some("Audit.Test"))?;
        let occupied = workdir.path().join("occupied.bin");
        fs::write(&occupied, b"must remain untouched")?;
        assert!(matches!(
            manager.restore(&rec.id, Some(&occupied), false),
            Err(QuarantineError::DestinationExists(_))
        ));
        assert_eq!(fs::read(&occupied)?, b"must remain untouched");

        // All 4 vault self-diagnostic checks must pass cleanly.
        let checks = manager.run_vault_self_checks();
        assert_eq!(checks.len(), 4);
        assert!(
            checks.iter().all(|c| c.passed),
            "expected all vault self-checks to pass: {checks:?}"
        );
        Ok(())
    }
}
