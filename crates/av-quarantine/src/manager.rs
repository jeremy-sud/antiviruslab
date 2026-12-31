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

use av_core::{ScanReport, SinglePassAnalyzer};
use chrono::Utc;
use serde::{Deserialize, Serialize};
use tracing::{info, warn};
use uuid::Uuid;

use crate::crypto::{
    VaultKey, build_aad, decode_nonce_hex, decrypt_blob, encrypt_blob, write_restricted_file,
};
use crate::error::{QuarantineError, QuarantineResult};
use crate::store::{QuarantineRecord, QuarantineStatus, QuarantineStore, TelemetryEvent};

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

        let blob_path = self.blobs_dir.join(&record.vault_filename);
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

        let mut out = OpenOptions::new()
            .write(true)
            .create(true)
            .truncate(true)
            .open(&target_path)
            .map_err(|err| QuarantineError::io_with_path(&target_path, err))?;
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
        let blob_path = self.blobs_dir.join(&record.vault_filename);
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

    /// Exposes a reference to the underlying [`QuarantineStore`] for hash reputation updates.
    ///
    /// Complexity: $O(1)$ time and space.
    pub const fn store(&self) -> &QuarantineStore {
        &self.store
    }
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
}
