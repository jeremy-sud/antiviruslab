//! SQLite WAL persistence for quarantine metadata, Layer 1 hash reputation,
//! and structured scan telemetry events.
//!
//! Uses `rusqlite` with `bundled` SQLite in Write-Ahead Logging (`WAL`) mode
//! for concurrent readers and crash-safe metadata updates.

use std::path::Path;
use std::sync::Mutex;

use av_core::{
    EngineError, EngineResult, HashReputation, HashReputationLookup, ScanReport,
    TrustedSignerLookup,
};
use chrono::Utc;
use rusqlite::{Connection, OptionalExtension, params};
use serde::{Deserialize, Serialize};
use tracing::debug;

use crate::error::{QuarantineError, QuarantineResult};

/// Current SQLite WAL catalog schema version managed by automatic migrations (`1.0.0` LTS).
pub const CURRENT_SQLITE_SCHEMA_VERSION: u32 = 2;

/// Audit record describing a SQLite schema migration applied to `catalog.db`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SchemaMigrationRecord {
    /// Monotonically increasing integer schema version (`1`, `2`, ...).
    pub version: u32,
    /// Human-readable migration name (e.g., `001_initial_tables`).
    pub name: String,
    /// RFC 3339 UTC timestamp when the migration was committed.
    pub applied_at: String,
}

/// Lifecycle state of an isolated quarantine record.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum QuarantineStatus {
    /// Sample is encrypted and stored inside the isolated vault.
    Quarantined,
    /// Sample has been decrypted, verified, and restored to disk.
    Restored,
    /// Encrypted sample has been securely zeroed and removed from the vault.
    Deleted,
}

impl QuarantineStatus {
    /// Converts this lifecycle status into its canonical SQLite text value.
    ///
    /// Complexity: $O(1)$ time and space.
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Quarantined => "quarantined",
            Self::Restored => "restored",
            Self::Deleted => "deleted",
        }
    }

    /// Parses a SQLite status string back into [`QuarantineStatus`].
    ///
    /// Complexity: $O(1)$ time and space.
    pub fn parse(raw: &str) -> Self {
        match raw {
            "restored" => Self::Restored,
            "deleted" => Self::Deleted,
            _ => Self::Quarantined,
        }
    }
}

impl std::fmt::Display for QuarantineStatus {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(self.as_str())
    }
}

/// Complete metadata row for a quarantined artifact stored in SQLite.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct QuarantineRecord {
    /// Unique UUID v4 identifier of the quarantine record.
    pub id: String,
    /// Original filesystem path prior to isolation.
    pub original_path: String,
    /// Relative filename of the encrypted blob inside the vault's `blobs/` directory.
    pub vault_filename: String,
    /// Lowercase hex `SHA-256` digest of the original plaintext file.
    pub sha256: String,
    /// Lowercase hex `BLAKE3` digest of the original plaintext file.
    pub blake3: String,
    /// Original plaintext byte size.
    pub file_size: u64,
    /// Threat verdict recorded at quarantine time (`malicious`, `suspicious`, etc.).
    pub verdict: String,
    /// Primary signature or heuristic threat label.
    pub threat_name: String,
    /// Heuristic risk score (`0..=100`).
    pub score: u32,
    /// Hex-encoded 96-bit ChaCha20-Poly1305 AEAD nonce.
    pub nonce_hex: String,
    /// Current lifecycle state (`quarantined`, `restored`, `deleted`).
    pub status: QuarantineStatus,
    /// RFC 3339 UTC timestamp when the artifact was quarantined.
    pub quarantined_at: String,
    /// Optional RFC 3339 UTC timestamp when the artifact was restored.
    pub restored_at: Option<String>,
    /// Optional destination path where the artifact was restored.
    pub restored_path: Option<String>,
}

/// Persisted Layer 1 hash reputation entry stored in SQLite WAL.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct HashReputationEntry {
    /// Lowercase 64-character hexadecimal `SHA-256` or `BLAKE3` digest.
    pub hash_hex: String,
    /// Digest algorithm (`sha256` or `blake3`).
    pub algorithm: String,
    /// Classification (`allow` or `block`).
    pub classification: String,
    /// Human-readable reason (for `allow`) or threat name (for `block`).
    pub label: String,
    /// RFC 3339 UTC timestamp of the last update.
    pub updated_at: String,
}

/// Input row accepted by bulk CSV/JSON Layer 1 hash reputation imports.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct HashImportRow {
    /// 64-character hexadecimal `SHA-256` or `BLAKE3` digest.
    pub hash_hex: String,
    /// Digest algorithm (`sha256` or `blake3`).
    pub algorithm: String,
    /// Classification (`allow` or `block`).
    pub classification: String,
    /// Reason or threat label associated with the digest.
    pub label: String,
}

/// Summary returned after executing a transactional bulk hash reputation import.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct HashImportSummary {
    /// Number of valid rows inserted or updated inside SQLite.
    pub imported: usize,
    /// Number of empty or comment lines skipped (always `0` for JSON arrays).
    pub skipped: usize,
}

/// Persisted trusted X.509 publisher certificate entry stored in SQLite WAL.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct TrustedSignerEntry {
    /// Lowercase 64-character hex `SHA-256` thumbprint of the X.509 DER certificate.
    pub thumbprint_sha256: String,
    /// Human-readable publisher or vendor name.
    pub publisher_name: String,
    /// RFC 3339 UTC timestamp when the signer was added or updated.
    pub added_at: String,
}

/// Persisted audit record of a completed scan event stored in SQLite telemetry.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct TelemetryEvent {
    /// Auto-incrementing event identifier.
    pub id: i64,
    /// Scanned target path or label.
    pub target: String,
    /// Lowercase hex `SHA-256` digest of the scanned artifact.
    pub sha256: String,
    /// Verdict emitted (`clean`, `suspicious`, `malicious`).
    pub verdict: String,
    /// Heuristic score (`0..=100`).
    pub score: u32,
    /// Primary threat label.
    pub threat_name: String,
    /// RFC 3339 UTC timestamp when the event was recorded.
    pub recorded_at: String,
}

/// Persisted behavioral EDR alert generated by the process/file correlation engine.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct EdrAlertRecord {
    /// Unique UUID v4 alert identifier.
    pub id: String,
    /// Correlation rule identifier (e.g., `EDR_WEBSERVER_SHELL_SPAWN`).
    pub rule_id: String,
    /// Human-readable alert title/summary.
    pub title: String,
    /// Alert severity (`low`, `medium`, `high`, `critical`).
    pub severity: String,
    /// Risk score (`0..=100`).
    pub score: u32,
    /// Process ID associated with the behavioral alert.
    pub pid: i32,
    /// Optional parent process ID.
    pub ppid: Option<i32>,
    /// Process short name (`comm`).
    pub comm: String,
    /// Optional parent process short name.
    pub parent_comm: Option<String>,
    /// Optional resolved executable path.
    pub exe_path: Option<String>,
    /// Process command line argv tokens.
    pub cmdline: Vec<String>,
    /// Optional remote network address correlated with the alert.
    pub remote_addr: Option<String>,
    /// Optional remote TCP/UDP port correlated with the alert.
    pub remote_port: Option<u16>,
    /// Optional related filesystem artifact path (for cross-domain file+process alerts).
    pub related_file: Option<String>,
    /// RFC 3339 UTC timestamp when the alert was emitted.
    pub observed_at: String,
}

/// Thread-safe SQLite WAL database managing quarantine metadata, Layer 1 hash reputation,
/// and scan telemetry events.
pub struct QuarantineStore {
    conn: Mutex<Connection>,
}

impl QuarantineStore {
    /// Opens (or initializes) the SQLite database at `db_path` in WAL mode and ensures
    /// all tables and indices exist.
    ///
    /// Complexity: $O(1)$ amortized initialization time.
    pub fn open(db_path: &Path) -> QuarantineResult<Self> {
        if let Some(parent) = db_path.parent() {
            std::fs::create_dir_all(parent)
                .map_err(|err| QuarantineError::io_with_path(parent, err))?;
        }
        let mut conn = Connection::open(db_path)?;
        configure_and_migrate(&mut conn)?;
        debug!(db = %db_path.display(), "opened SQLite WAL quarantine store");
        Ok(Self {
            conn: Mutex::new(conn),
        })
    }

    /// Inserts a new [`QuarantineRecord`] into the SQLite catalog.
    ///
    /// Complexity: $O(\log N)$ B-tree index insertion time.
    pub fn insert_record(&self, record: &QuarantineRecord) -> QuarantineResult<()> {
        let conn = self
            .conn
            .lock()
            .map_err(|_| QuarantineError::LockPoisoned)?;
        conn.execute(
            "INSERT INTO quarantine_entries (
                id, original_path, vault_filename, sha256, blake3, file_size,
                verdict, threat_name, score, nonce_hex, status,
                quarantined_at, restored_at, restored_path
            ) VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, ?11, ?12, ?13, ?14)",
            params![
                record.id,
                record.original_path,
                record.vault_filename,
                record.sha256,
                record.blake3,
                record.file_size as i64,
                record.verdict,
                record.threat_name,
                i64::from(record.score),
                record.nonce_hex,
                record.status.as_str(),
                record.quarantined_at,
                record.restored_at,
                record.restored_path,
            ],
        )?;
        Ok(())
    }

    /// Fetches a single [`QuarantineRecord`] by UUID, returning [`QuarantineError::NotFound`] if absent.
    ///
    /// Complexity: $O(\log N)$ primary-key lookup.
    pub fn get_record(&self, id: &str) -> QuarantineResult<QuarantineRecord> {
        let conn = self
            .conn
            .lock()
            .map_err(|_| QuarantineError::LockPoisoned)?;
        let record = conn
            .query_row(
                "SELECT id, original_path, vault_filename, sha256, blake3, file_size,
                        verdict, threat_name, score, nonce_hex, status,
                        quarantined_at, restored_at, restored_path
                 FROM quarantine_entries
                 WHERE id = ?1",
                params![id],
                row_to_record,
            )
            .optional()?;

        record.ok_or_else(|| QuarantineError::NotFound(id.to_string()))
    }

    /// Lists quarantine records ordered newest-first.
    ///
    /// When `include_all` is `false`, returns only active [`QuarantineStatus::Quarantined`] entries.
    ///
    /// Complexity: $O(N \log N)$ where $N$ is the number of matching records.
    pub fn list_records(&self, include_all: bool) -> QuarantineResult<Vec<QuarantineRecord>> {
        let conn = self
            .conn
            .lock()
            .map_err(|_| QuarantineError::LockPoisoned)?;
        let mut records = Vec::new();

        if include_all {
            let mut stmt = conn.prepare(
                "SELECT id, original_path, vault_filename, sha256, blake3, file_size,
                        verdict, threat_name, score, nonce_hex, status,
                        quarantined_at, restored_at, restored_path
                 FROM quarantine_entries
                 ORDER BY quarantined_at DESC",
            )?;
            let rows = stmt.query_map([], row_to_record)?;
            for row in rows {
                records.push(row?);
            }
        } else {
            let mut stmt = conn.prepare(
                "SELECT id, original_path, vault_filename, sha256, blake3, file_size,
                        verdict, threat_name, score, nonce_hex, status,
                        quarantined_at, restored_at, restored_path
                 FROM quarantine_entries
                 WHERE status = 'quarantined'
                 ORDER BY quarantined_at DESC",
            )?;
            let rows = stmt.query_map([], row_to_record)?;
            for row in rows {
                records.push(row?);
            }
        }

        Ok(records)
    }

    /// Marks an entry as [`QuarantineStatus::Restored`] along with timestamp and restoration path.
    ///
    /// Complexity: $O(\log N)$ primary-key update.
    pub fn mark_restored(
        &self,
        id: &str,
        restored_at: &str,
        restored_path: &str,
    ) -> QuarantineResult<()> {
        let conn = self
            .conn
            .lock()
            .map_err(|_| QuarantineError::LockPoisoned)?;
        let updated = conn.execute(
            "UPDATE quarantine_entries
             SET status = 'restored', restored_at = ?2, restored_path = ?3
             WHERE id = ?1",
            params![id, restored_at, restored_path],
        )?;
        if updated == 0 {
            return Err(QuarantineError::NotFound(id.to_string()));
        }
        Ok(())
    }

    /// Marks an entry as [`QuarantineStatus::Deleted`] after secure vault blob erasure.
    ///
    /// Complexity: $O(\log N)$ primary-key update.
    pub fn mark_deleted(&self, id: &str) -> QuarantineResult<()> {
        let conn = self
            .conn
            .lock()
            .map_err(|_| QuarantineError::LockPoisoned)?;
        let updated = conn.execute(
            "UPDATE quarantine_entries
             SET status = 'deleted'
             WHERE id = ?1",
            params![id],
        )?;
        if updated == 0 {
            return Err(QuarantineError::NotFound(id.to_string()));
        }
        Ok(())
    }

    /// Upserts a `SHA-256` or `BLAKE3` digest into the Layer 1 allowlist table.
    ///
    /// Complexity: $O(\log N)$ B-tree upsert.
    pub fn upsert_allowlist(
        &self,
        hash_hex: &str,
        algorithm: &str,
        reason: &str,
    ) -> QuarantineResult<()> {
        let conn = self
            .conn
            .lock()
            .map_err(|_| QuarantineError::LockPoisoned)?;
        let normalized = hash_hex.to_ascii_lowercase();
        let now = Utc::now().to_rfc3339();
        conn.execute(
            "INSERT INTO hash_reputation (hash_hex, algorithm, classification, label, updated_at)
             VALUES (?1, ?2, 'allow', ?3, ?4)
             ON CONFLICT(hash_hex) DO UPDATE SET
                 algorithm = excluded.algorithm,
                 classification = 'allow',
                 label = excluded.label,
                 updated_at = excluded.updated_at",
            params![normalized, algorithm, reason, now],
        )?;
        Ok(())
    }

    /// Upserts a `SHA-256` or `BLAKE3` digest into the Layer 1 blocklist table.
    ///
    /// Complexity: $O(\log N)$ B-tree upsert.
    pub fn upsert_blocklist(
        &self,
        hash_hex: &str,
        algorithm: &str,
        threat_name: &str,
    ) -> QuarantineResult<()> {
        let conn = self
            .conn
            .lock()
            .map_err(|_| QuarantineError::LockPoisoned)?;
        let normalized = hash_hex.to_ascii_lowercase();
        let now = Utc::now().to_rfc3339();
        conn.execute(
            "INSERT INTO hash_reputation (hash_hex, algorithm, classification, label, updated_at)
             VALUES (?1, ?2, 'block', ?3, ?4)
             ON CONFLICT(hash_hex) DO UPDATE SET
                 algorithm = excluded.algorithm,
                 classification = 'block',
                 label = excluded.label,
                 updated_at = excluded.updated_at",
            params![normalized, algorithm, threat_name, now],
        )?;
        Ok(())
    }

    /// Lists Layer 1 hash reputation entries ordered newest-first, optionally filtered
    /// by `classification` (`"allow"` or `"block"`).
    ///
    /// Complexity: $O(N \log N)$ where $N$ is the number of matching rows.
    pub fn list_reputation(
        &self,
        classification: Option<&str>,
    ) -> QuarantineResult<Vec<HashReputationEntry>> {
        let conn = self
            .conn
            .lock()
            .map_err(|_| QuarantineError::LockPoisoned)?;
        let mut entries = Vec::new();

        if let Some(filter_raw) = classification {
            let filter = normalize_classification(filter_raw)?;
            let mut stmt = conn.prepare(
                "SELECT hash_hex, algorithm, classification, label, updated_at
                 FROM hash_reputation
                 WHERE classification = ?1
                 ORDER BY updated_at DESC, hash_hex ASC",
            )?;
            let rows = stmt.query_map(params![filter], row_to_reputation)?;
            for row in rows {
                entries.push(row?);
            }
        } else {
            let mut stmt = conn.prepare(
                "SELECT hash_hex, algorithm, classification, label, updated_at
                 FROM hash_reputation
                 ORDER BY updated_at DESC, hash_hex ASC",
            )?;
            let rows = stmt.query_map([], row_to_reputation)?;
            for row in rows {
                entries.push(row?);
            }
        }

        Ok(entries)
    }

    /// Removes a hash digest from the Layer 1 reputation table.
    ///
    /// Returns `true` if a matching row was deleted, or `false` if not present.
    ///
    /// Complexity: $O(\log N)$ primary-key deletion.
    pub fn remove_reputation(&self, hash_hex: &str) -> QuarantineResult<bool> {
        let conn = self
            .conn
            .lock()
            .map_err(|_| QuarantineError::LockPoisoned)?;
        let normalized = hash_hex.trim().to_ascii_lowercase();
        let deleted = conn.execute(
            "DELETE FROM hash_reputation WHERE hash_hex = ?1",
            params![normalized],
        )?;
        Ok(deleted > 0)
    }

    /// Validates and atomically imports a batch of [`HashImportRow`] entries inside a single
    /// SQLite transaction.
    ///
    /// If any row fails validation (invalid hex length, unknown algorithm, or unknown
    /// classification), the entire transaction is rolled back without partial writes.
    ///
    /// Complexity: $O(M \log(N + M))$ for $M$ imported rows.
    pub fn import_reputation_batch(
        &self,
        rows: &[HashImportRow],
    ) -> QuarantineResult<HashImportSummary> {
        // Validate every row upfront before acquiring the DB transaction.
        let mut validated = Vec::with_capacity(rows.len());
        for (idx, row) in rows.iter().enumerate() {
            let (hash_hex, algorithm, classification) =
                validate_reputation_fields(&row.hash_hex, &row.algorithm, &row.classification)
                    .map_err(|err| {
                        QuarantineError::InvalidInput(format!("row #{}: {err}", idx + 1))
                    })?;
            let label = if row.label.trim().is_empty() {
                "imported".to_string()
            } else {
                row.label.trim().to_string()
            };
            validated.push((hash_hex, algorithm, classification, label));
        }

        let mut conn = self
            .conn
            .lock()
            .map_err(|_| QuarantineError::LockPoisoned)?;
        let tx = conn.transaction()?;
        let now = Utc::now().to_rfc3339();
        {
            let mut stmt = tx.prepare(
                "INSERT INTO hash_reputation (hash_hex, algorithm, classification, label, updated_at)
                 VALUES (?1, ?2, ?3, ?4, ?5)
                 ON CONFLICT(hash_hex) DO UPDATE SET
                     algorithm = excluded.algorithm,
                     classification = excluded.classification,
                     label = excluded.label,
                     updated_at = excluded.updated_at",
            )?;
            for (hash_hex, algorithm, classification, label) in &validated {
                stmt.execute(params![hash_hex, algorithm, classification, label, now])?;
            }
        }
        tx.commit()?;

        Ok(HashImportSummary {
            imported: validated.len(),
            skipped: 0,
        })
    }

    /// Registers or updates a trusted X.509 publisher certificate `SHA-256` thumbprint.
    ///
    /// Complexity: $O(\log N)$ B-tree upsert.
    pub fn upsert_trusted_signer(
        &self,
        thumbprint_sha256: &str,
        publisher_name: &str,
    ) -> QuarantineResult<TrustedSignerEntry> {
        let normalized = validate_sha256_hex(thumbprint_sha256)?;
        let publisher = publisher_name.trim();
        if publisher.is_empty() {
            return Err(QuarantineError::InvalidInput(
                "publisher_name must be non-empty".to_string(),
            ));
        }
        let added_at = Utc::now().to_rfc3339();
        let conn = self
            .conn
            .lock()
            .map_err(|_| QuarantineError::LockPoisoned)?;
        conn.execute(
            "INSERT INTO trusted_signers (thumbprint_sha256, publisher_name, added_at)
             VALUES (?1, ?2, ?3)
             ON CONFLICT(thumbprint_sha256) DO UPDATE SET
                 publisher_name = excluded.publisher_name,
                 added_at = excluded.added_at",
            params![normalized, publisher, added_at],
        )?;
        Ok(TrustedSignerEntry {
            thumbprint_sha256: normalized,
            publisher_name: publisher.to_string(),
            added_at,
        })
    }

    /// Removes a trusted X.509 certificate thumbprint from SQLite.
    ///
    /// Complexity: $O(\log N)$ primary-key deletion.
    pub fn remove_trusted_signer(&self, thumbprint_sha256: &str) -> QuarantineResult<bool> {
        let conn = self
            .conn
            .lock()
            .map_err(|_| QuarantineError::LockPoisoned)?;
        let normalized = thumbprint_sha256.trim().to_ascii_lowercase();
        let deleted = conn.execute(
            "DELETE FROM trusted_signers WHERE thumbprint_sha256 = ?1",
            params![normalized],
        )?;
        Ok(deleted > 0)
    }

    /// Lists all trusted X.509 publisher certificates ordered newest-first.
    ///
    /// Complexity: $O(N \log N)$.
    pub fn list_trusted_signers(&self) -> QuarantineResult<Vec<TrustedSignerEntry>> {
        let conn = self
            .conn
            .lock()
            .map_err(|_| QuarantineError::LockPoisoned)?;
        let mut stmt = conn.prepare(
            "SELECT thumbprint_sha256, publisher_name, added_at
             FROM trusted_signers
             ORDER BY added_at DESC, thumbprint_sha256 ASC",
        )?;
        let rows = stmt.query_map([], |row| {
            Ok(TrustedSignerEntry {
                thumbprint_sha256: row.get(0)?,
                publisher_name: row.get(1)?,
                added_at: row.get(2)?,
            })
        })?;
        let mut entries = Vec::new();
        for row in rows {
            entries.push(row?);
        }
        Ok(entries)
    }

    /// Persists a structured scan telemetry event into SQLite WAL storage.
    ///
    /// Complexity: $O(\log N)$ insertion time.
    pub fn record_telemetry(&self, report: &ScanReport) -> QuarantineResult<()> {
        let conn = self
            .conn
            .lock()
            .map_err(|_| QuarantineError::LockPoisoned)?;
        let indicators_json = serde_json::to_string(&report.indicators)?;
        let now = Utc::now().to_rfc3339();
        conn.execute(
            "INSERT INTO scan_telemetry (
                target, sha256, verdict, score, threat_name, indicators_json, recorded_at
            ) VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7)",
            params![
                report.target,
                report.metrics.sha256,
                report.verdict.to_string(),
                i64::from(report.score),
                report.primary_threat_name(),
                indicators_json,
                now,
            ],
        )?;
        Ok(())
    }

    /// Queries the most recent `limit` scan telemetry events ordered newest-first.
    ///
    /// Complexity: $O(limit \cdot \log N)$.
    pub fn recent_telemetry(&self, limit: usize) -> QuarantineResult<Vec<TelemetryEvent>> {
        self.query_telemetry(limit, None, None)
    }

    /// Queries scan telemetry events ordered newest-first with optional `verdict` and
    /// `sha256` exact filters.
    ///
    /// Complexity: $O(N)$ worst-case filtered scan, bounded by `limit`.
    pub fn query_telemetry(
        &self,
        limit: usize,
        verdict: Option<&str>,
        sha256: Option<&str>,
    ) -> QuarantineResult<Vec<TelemetryEvent>> {
        let conn = self
            .conn
            .lock()
            .map_err(|_| QuarantineError::LockPoisoned)?;
        let verdict_norm = verdict.map(|v| v.trim().to_ascii_lowercase());
        let sha_norm = sha256.map(|h| h.trim().to_ascii_lowercase());

        let mut stmt = conn.prepare(
            "SELECT id, target, sha256, verdict, score, threat_name, recorded_at
             FROM scan_telemetry
             WHERE (?1 IS NULL OR verdict = ?1)
               AND (?2 IS NULL OR sha256 = ?2)
             ORDER BY id DESC
             LIMIT ?3",
        )?;
        let rows = stmt.query_map(params![verdict_norm, sha_norm, limit as i64], |row| {
            let score_raw: i64 = row.get(4)?;
            Ok(TelemetryEvent {
                id: row.get(0)?,
                target: row.get(1)?,
                sha256: row.get(2)?,
                verdict: row.get(3)?,
                score: u32::try_from(score_raw).unwrap_or(0),
                threat_name: row.get(5)?,
                recorded_at: row.get(6)?,
            })
        })?;
        let mut events = Vec::new();
        for row in rows {
            events.push(row?);
        }
        Ok(events)
    }

    /// Persists a behavioral [`EdrAlertRecord`] into the SQLite WAL `edr_alerts` table.
    ///
    /// Complexity: $O(\log N)$ insertion time.
    pub fn record_edr_alert(&self, alert: &EdrAlertRecord) -> QuarantineResult<()> {
        let conn = self
            .conn
            .lock()
            .map_err(|_| QuarantineError::LockPoisoned)?;
        let cmdline_json = serde_json::to_string(&alert.cmdline)?;
        conn.execute(
            "INSERT INTO edr_alerts (
                id, rule_id, title, severity, score, pid, ppid, comm, parent_comm,
                exe_path, cmdline_json, remote_addr, remote_port, related_file, observed_at
            ) VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, ?11, ?12, ?13, ?14, ?15)",
            params![
                alert.id,
                alert.rule_id,
                alert.title,
                alert.severity.to_ascii_lowercase(),
                i64::from(alert.score),
                i64::from(alert.pid),
                alert.ppid.map(i64::from),
                alert.comm,
                alert.parent_comm,
                alert.exe_path,
                cmdline_json,
                alert.remote_addr,
                alert.remote_port.map(i64::from),
                alert.related_file,
                alert.observed_at,
            ],
        )?;
        Ok(())
    }

    /// Queries behavioral [`EdrAlertRecord`] entries ordered newest-first with optional
    /// `severity` and `rule_id` filters.
    ///
    /// Complexity: $O(N)$ worst-case filtered scan, bounded by `limit`.
    pub fn query_edr_alerts(
        &self,
        limit: usize,
        severity: Option<&str>,
        rule_id: Option<&str>,
    ) -> QuarantineResult<Vec<EdrAlertRecord>> {
        let conn = self
            .conn
            .lock()
            .map_err(|_| QuarantineError::LockPoisoned)?;
        let sev_norm = severity.map(|s| s.trim().to_ascii_lowercase());
        let rule_norm = rule_id.map(|r| r.trim().to_string());

        let mut stmt = conn.prepare(
            "SELECT id, rule_id, title, severity, score, pid, ppid, comm, parent_comm,
                    exe_path, cmdline_json, remote_addr, remote_port, related_file, observed_at
             FROM edr_alerts
             WHERE (?1 IS NULL OR severity = ?1)
               AND (?2 IS NULL OR rule_id = ?2)
             ORDER BY observed_at DESC
             LIMIT ?3",
        )?;
        let rows = stmt.query_map(params![sev_norm, rule_norm, limit as i64], |row| {
            let score_raw: i64 = row.get(4)?;
            let pid_raw: i64 = row.get(5)?;
            let ppid_raw: Option<i64> = row.get(6)?;
            let cmdline_raw: String = row.get(10)?;
            let remote_port_raw: Option<i64> = row.get(12)?;
            let cmdline: Vec<String> = serde_json::from_str(&cmdline_raw).unwrap_or_default();
            Ok(EdrAlertRecord {
                id: row.get(0)?,
                rule_id: row.get(1)?,
                title: row.get(2)?,
                severity: row.get(3)?,
                score: u32::try_from(score_raw).unwrap_or(0),
                pid: i32::try_from(pid_raw).unwrap_or(0),
                ppid: ppid_raw.and_then(|v| i32::try_from(v).ok()),
                comm: row.get(7)?,
                parent_comm: row.get(8)?,
                exe_path: row.get(9)?,
                cmdline,
                remote_addr: row.get(11)?,
                remote_port: remote_port_raw.and_then(|v| u16::try_from(v).ok()),
                related_file: row.get(13)?,
                observed_at: row.get(14)?,
            })
        })?;

        let mut alerts = Vec::new();
        for row in rows {
            alerts.push(row?);
        }
        Ok(alerts)
    }

    /// Returns the active SQLite journal mode string (expected `"wal"`).
    ///
    /// Complexity: $O(1)$ time and space.
    pub fn journal_mode(&self) -> QuarantineResult<String> {
        let conn = self
            .conn
            .lock()
            .map_err(|_| QuarantineError::LockPoisoned)?;
        let mode: String = conn.pragma_query_value(None, "journal_mode", |row| row.get(0))?;
        Ok(mode)
    }

    /// Returns the active SQLite schema version recorded in `PRAGMA user_version`.
    ///
    /// Complexity: $O(1)$ time and space.
    pub fn schema_version(&self) -> QuarantineResult<u32> {
        let conn = self
            .conn
            .lock()
            .map_err(|_| QuarantineError::LockPoisoned)?;
        let raw: i64 = conn.pragma_query_value(None, "user_version", |row| row.get(0))?;
        Ok(u32::try_from(raw).unwrap_or(0))
    }

    /// Returns the ordered audit log of schema migrations applied to this catalog database.
    ///
    /// Complexity: $O(M)$ where $M$ is the number of applied migrations.
    pub fn applied_migrations(&self) -> QuarantineResult<Vec<SchemaMigrationRecord>> {
        let conn = self
            .conn
            .lock()
            .map_err(|_| QuarantineError::LockPoisoned)?;
        let mut stmt = conn.prepare(
            "SELECT version, name, applied_at
             FROM schema_migrations
             ORDER BY version ASC",
        )?;
        let rows = stmt.query_map([], |row| {
            let ver_raw: i64 = row.get(0)?;
            Ok(SchemaMigrationRecord {
                version: u32::try_from(ver_raw).unwrap_or(0),
                name: row.get(1)?,
                applied_at: row.get(2)?,
            })
        })?;
        let mut migrations = Vec::new();
        for row in rows {
            migrations.push(row?);
        }
        Ok(migrations)
    }

    /// Prunes excess historical telemetry/alerts (and optionally archived quarantine rows),
    /// then checkpoints the WAL log and runs `VACUUM` to reclaim disk space.
    ///
    /// Active `'quarantined'` records are never deleted by this operation.
    /// Returns `(telemetry_pruned, alerts_pruned, archived_quarantine_pruned)`.
    ///
    /// Complexity: $O(N)$ over retained database pages.
    pub fn compact_history(
        &self,
        keep_telemetry: usize,
        keep_alerts: usize,
        prune_archived_quarantine: bool,
    ) -> QuarantineResult<(usize, usize, usize)> {
        let conn = self
            .conn
            .lock()
            .map_err(|_| QuarantineError::LockPoisoned)?;

        let telemetry_pruned = conn.execute(
            "DELETE FROM scan_telemetry
             WHERE id NOT IN (
                 SELECT id FROM scan_telemetry ORDER BY id DESC LIMIT ?1
             )",
            params![keep_telemetry as i64],
        )?;

        let alerts_pruned = conn.execute(
            "DELETE FROM edr_alerts
             WHERE id NOT IN (
                 SELECT id FROM edr_alerts ORDER BY observed_at DESC LIMIT ?1
             )",
            params![keep_alerts as i64],
        )?;

        let archived_pruned = if prune_archived_quarantine {
            conn.execute(
                "DELETE FROM quarantine_entries WHERE status IN ('restored', 'deleted')",
                [],
            )?
        } else {
            0
        };

        conn.execute_batch("PRAGMA wal_checkpoint(TRUNCATE); VACUUM;")?;
        debug!(
            telemetry_pruned,
            alerts_pruned, archived_pruned, "compacted SQLite WAL quarantine storage"
        );
        Ok((telemetry_pruned, alerts_pruned, archived_pruned))
    }
}

impl HashReputationLookup for QuarantineStore {
    fn lookup(&self, sha256: &str, blake3: &str) -> EngineResult<HashReputation> {
        let conn = self
            .conn
            .lock()
            .map_err(|_| EngineError::ReputationLookup("database lock poisoned".to_string()))?;

        let sha_key = sha256.to_ascii_lowercase();
        let b3_key = blake3.to_ascii_lowercase();

        // Check both SHA-256 and BLAKE3; prioritize blocklist over allowlist if both exist.
        let mut stmt = conn
            .prepare(
                "SELECT classification, label
                 FROM hash_reputation
                 WHERE hash_hex = ?1 OR hash_hex = ?2",
            )
            .map_err(|err| EngineError::ReputationLookup(err.to_string()))?;

        let rows = stmt
            .query_map(params![sha_key, b3_key], |row| {
                Ok((row.get::<_, String>(0)?, row.get::<_, String>(1)?))
            })
            .map_err(|err| EngineError::ReputationLookup(err.to_string()))?;

        let mut allow_reason: Option<String> = None;
        for row in rows {
            let (classification, label) =
                row.map_err(|err| EngineError::ReputationLookup(err.to_string()))?;
            if classification == "block" {
                return Ok(HashReputation::Blocklisted { threat_name: label });
            }
            if classification == "allow" {
                allow_reason = Some(label);
            }
        }

        if let Some(reason) = allow_reason {
            return Ok(HashReputation::Allowlisted {
                reason: Some(reason),
            });
        }

        Ok(HashReputation::Unknown)
    }
}

impl TrustedSignerLookup for QuarantineStore {
    fn is_trusted_thumbprint(&self, cert_sha256_hex: &str) -> EngineResult<bool> {
        let conn = self
            .conn
            .lock()
            .map_err(|_| EngineError::ReputationLookup("database lock poisoned".to_string()))?;
        let key = cert_sha256_hex.trim().to_ascii_lowercase();
        let found: Option<i64> = conn
            .query_row(
                "SELECT 1 FROM trusted_signers WHERE thumbprint_sha256 = ?1",
                params![key],
                |row| row.get(0),
            )
            .optional()
            .map_err(|err| EngineError::ReputationLookup(err.to_string()))?;
        Ok(found.is_some())
    }
}

const MIGRATION_V1_SQL: &str = "
    CREATE TABLE IF NOT EXISTS quarantine_entries (
        id              TEXT PRIMARY KEY,
        original_path   TEXT NOT NULL,
        vault_filename  TEXT NOT NULL,
        sha256          TEXT NOT NULL,
        blake3          TEXT NOT NULL,
        file_size       INTEGER NOT NULL,
        verdict         TEXT NOT NULL,
        threat_name     TEXT NOT NULL,
        score           INTEGER NOT NULL,
        nonce_hex       TEXT NOT NULL,
        status          TEXT NOT NULL,
        quarantined_at  TEXT NOT NULL,
        restored_at     TEXT,
        restored_path   TEXT
    );
    CREATE INDEX IF NOT EXISTS idx_quarantine_status
        ON quarantine_entries (status);
    CREATE INDEX IF NOT EXISTS idx_quarantine_sha256
        ON quarantine_entries (sha256);

    CREATE TABLE IF NOT EXISTS hash_reputation (
        hash_hex        TEXT PRIMARY KEY,
        algorithm       TEXT NOT NULL,
        classification  TEXT NOT NULL,
        label           TEXT NOT NULL,
        updated_at      TEXT NOT NULL
    );
    CREATE INDEX IF NOT EXISTS idx_hash_reputation_class
        ON hash_reputation (classification);

    CREATE TABLE IF NOT EXISTS trusted_signers (
        thumbprint_sha256 TEXT PRIMARY KEY,
        publisher_name    TEXT NOT NULL,
        added_at          TEXT NOT NULL
    );

    CREATE TABLE IF NOT EXISTS scan_telemetry (
        id              INTEGER PRIMARY KEY AUTOINCREMENT,
        target          TEXT NOT NULL,
        sha256          TEXT NOT NULL,
        verdict         TEXT NOT NULL,
        score           INTEGER NOT NULL,
        threat_name     TEXT NOT NULL,
        indicators_json TEXT NOT NULL,
        recorded_at     TEXT NOT NULL
    );
    CREATE INDEX IF NOT EXISTS idx_telemetry_sha256
        ON scan_telemetry (sha256);

    CREATE TABLE IF NOT EXISTS edr_alerts (
        id              TEXT PRIMARY KEY,
        rule_id         TEXT NOT NULL,
        title           TEXT NOT NULL,
        severity        TEXT NOT NULL,
        score           INTEGER NOT NULL,
        pid             INTEGER NOT NULL,
        ppid            INTEGER,
        comm            TEXT NOT NULL,
        parent_comm     TEXT,
        exe_path        TEXT,
        cmdline_json    TEXT NOT NULL,
        remote_addr     TEXT,
        remote_port     INTEGER,
        related_file    TEXT,
        observed_at     TEXT NOT NULL
    );
    CREATE INDEX IF NOT EXISTS idx_edr_alerts_severity
        ON edr_alerts (severity);
    CREATE INDEX IF NOT EXISTS idx_edr_alerts_rule
        ON edr_alerts (rule_id);
";

const MIGRATION_V2_SQL: &str = "
    CREATE INDEX IF NOT EXISTS idx_quarantine_status_date
        ON quarantine_entries (status, quarantined_at DESC);
    CREATE INDEX IF NOT EXISTS idx_telemetry_verdict_id
        ON scan_telemetry (verdict, id DESC);
    CREATE INDEX IF NOT EXISTS idx_edr_alerts_severity_obs
        ON edr_alerts (severity, observed_at DESC);
";

const MIGRATIONS: &[(u32, &str, &str)] = &[
    (1, "001_initial_tables", MIGRATION_V1_SQL),
    (2, "002_v1_lts_composite_indices", MIGRATION_V2_SQL),
];

fn configure_and_migrate(conn: &mut Connection) -> QuarantineResult<()> {
    conn.pragma_update(None, "journal_mode", "WAL")?;
    conn.pragma_update(None, "synchronous", "FULL")?;
    conn.pragma_update(None, "foreign_keys", "ON")?;
    conn.pragma_update(None, "busy_timeout", 5000i64)?;

    let current_raw: i64 = conn.pragma_query_value(None, "user_version", |row| row.get(0))?;
    let current = u32::try_from(current_raw).unwrap_or(0);
    if current > CURRENT_SQLITE_SCHEMA_VERSION {
        return Err(QuarantineError::SchemaVersionUnsupported {
            found: current,
            supported: CURRENT_SQLITE_SCHEMA_VERSION,
        });
    }

    conn.execute_batch(
        "CREATE TABLE IF NOT EXISTS schema_migrations (
            version     INTEGER PRIMARY KEY,
            name        TEXT NOT NULL,
            applied_at  TEXT NOT NULL
        );",
    )?;

    for &(version, name, sql) in MIGRATIONS {
        if current >= version {
            continue;
        }
        let tx = conn.transaction_with_behavior(rusqlite::TransactionBehavior::Immediate)?;
        tx.execute_batch(sql)?;
        tx.execute(
            "INSERT OR REPLACE INTO schema_migrations (version, name, applied_at)
             VALUES (?1, ?2, ?3)",
            params![i64::from(version), name, Utc::now().to_rfc3339()],
        )?;
        tx.pragma_update(None, "user_version", i64::from(version))?;
        tx.commit()?;
        debug!(
            version,
            migration = name,
            "applied SQLite WAL schema migration"
        );
    }

    Ok(())
}

/// Parses CSV lines (`hash_hex,algorithm,classification,label`) into [`HashImportRow`] items.
///
/// Blank lines, `#` comments, and an optional header starting with `hash_hex` are skipped.
///
/// Complexity: $O(|content|)$ time and space.
pub fn parse_reputation_csv(content: &str) -> QuarantineResult<(Vec<HashImportRow>, usize)> {
    let mut rows = Vec::new();
    let mut skipped = 0usize;

    for (line_idx, raw_line) in content.lines().enumerate() {
        let line = raw_line.trim();
        if line.is_empty() || line.starts_with('#') {
            skipped = skipped.saturating_add(1);
            continue;
        }
        if line_idx == 0 && line.to_ascii_lowercase().starts_with("hash_hex,") {
            skipped = skipped.saturating_add(1);
            continue;
        }

        let mut parts = line.splitn(4, ',');
        let Some(hash_hex) = parts.next() else {
            return Err(QuarantineError::InvalidInput(format!(
                "CSV line {}: missing hash_hex column",
                line_idx + 1
            )));
        };
        let Some(algorithm) = parts.next() else {
            return Err(QuarantineError::InvalidInput(format!(
                "CSV line {}: missing algorithm column",
                line_idx + 1
            )));
        };
        let Some(classification) = parts.next() else {
            return Err(QuarantineError::InvalidInput(format!(
                "CSV line {}: missing classification column",
                line_idx + 1
            )));
        };
        let label = parts.next().unwrap_or("").trim().trim_matches('"');

        rows.push(HashImportRow {
            hash_hex: hash_hex.trim().trim_matches('"').to_string(),
            algorithm: algorithm.trim().trim_matches('"').to_string(),
            classification: classification.trim().trim_matches('"').to_string(),
            label: label.to_string(),
        });
    }

    Ok((rows, skipped))
}

/// Parses a JSON array of [`HashImportRow`] objects.
///
/// Complexity: $O(|content|)$ time and space.
pub fn parse_reputation_json(content: &str) -> QuarantineResult<Vec<HashImportRow>> {
    Ok(serde_json::from_str(content)?)
}

/// Validates a 64-character lowercase hex `SHA-256` digest or certificate thumbprint.
///
/// Complexity: $O(1)$ time and space.
pub fn validate_sha256_hex(hex_str: &str) -> QuarantineResult<String> {
    let digest = hex_str.trim().to_ascii_lowercase();
    if digest.len() != 64 || !digest.bytes().all(|b| b.is_ascii_hexdigit()) {
        return Err(QuarantineError::InvalidInput(format!(
            "SHA-256 digest must be 64 hexadecimal characters (got {} chars)",
            digest.len()
        )));
    }
    Ok(digest)
}

/// Validates a 64-character hex digest (`sha256` or `blake3`) and classification (`allow` or `block`).
///
/// Complexity: $O(1)$ time and space.
pub fn validate_reputation_fields(
    hash_hex: &str,
    algorithm: &str,
    classification: &str,
) -> QuarantineResult<(String, String, String)> {
    let digest = hash_hex.trim().to_ascii_lowercase();
    if digest.len() != 64 || !digest.bytes().all(|b| b.is_ascii_hexdigit()) {
        return Err(QuarantineError::InvalidInput(format!(
            "hash digest must be 64 hexadecimal characters (got {} chars)",
            digest.len()
        )));
    }
    let algo = normalize_algorithm(algorithm)?;
    let class = normalize_classification(classification)?;
    Ok((digest, algo, class))
}

fn normalize_algorithm(raw: &str) -> QuarantineResult<String> {
    match raw.trim().to_ascii_lowercase().as_str() {
        "sha256" | "sha-256" => Ok("sha256".to_string()),
        "blake3" => Ok("blake3".to_string()),
        other => Err(QuarantineError::InvalidInput(format!(
            "unsupported hash algorithm '{other}' (expected 'sha256' or 'blake3')"
        ))),
    }
}

fn normalize_classification(raw: &str) -> QuarantineResult<String> {
    match raw.trim().to_ascii_lowercase().as_str() {
        "allow" | "allowlist" => Ok("allow".to_string()),
        "block" | "blocklist" => Ok("block".to_string()),
        other => Err(QuarantineError::InvalidInput(format!(
            "unsupported classification '{other}' (expected 'allow' or 'block')"
        ))),
    }
}

fn row_to_reputation(row: &rusqlite::Row<'_>) -> rusqlite::Result<HashReputationEntry> {
    Ok(HashReputationEntry {
        hash_hex: row.get(0)?,
        algorithm: row.get(1)?,
        classification: row.get(2)?,
        label: row.get(3)?,
        updated_at: row.get(4)?,
    })
}

fn row_to_record(row: &rusqlite::Row<'_>) -> rusqlite::Result<QuarantineRecord> {
    let size_raw: i64 = row.get(5)?;
    let score_raw: i64 = row.get(8)?;
    let status_raw: String = row.get(10)?;

    Ok(QuarantineRecord {
        id: row.get(0)?,
        original_path: row.get(1)?,
        vault_filename: row.get(2)?,
        sha256: row.get(3)?,
        blake3: row.get(4)?,
        file_size: u64::try_from(size_raw).unwrap_or(0),
        verdict: row.get(6)?,
        threat_name: row.get(7)?,
        score: u32::try_from(score_raw).unwrap_or(0),
        nonce_hex: row.get(9)?,
        status: QuarantineStatus::parse(&status_raw),
        quarantined_at: row.get(11)?,
        restored_at: row.get(12)?,
        restored_path: row.get(13)?,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn sqlite_opens_in_wal_mode_and_serves_layer1_reputation()
    -> Result<(), Box<dyn std::error::Error>> {
        let dir = tempfile::tempdir()?;
        let store = QuarantineStore::open(&dir.path().join("catalog.db"))?;
        assert_eq!(store.journal_mode()?.to_ascii_lowercase(), "wal");

        store.upsert_allowlist("aaaa", "sha256", "signed system binary")?;
        store.upsert_blocklist("bbbb", "blake3", "Ransom.Test")?;

        assert_eq!(
            store.lookup("AAAA", "cccc")?,
            HashReputation::Allowlisted {
                reason: Some("signed system binary".to_string())
            }
        );
        assert_eq!(
            store.lookup("dddd", "BBBB")?,
            HashReputation::Blocklisted {
                threat_name: "Ransom.Test".to_string()
            }
        );
        assert_eq!(store.lookup("1111", "2222")?, HashReputation::Unknown);
        Ok(())
    }

    #[test]
    fn bulk_csv_and_json_import_list_and_remove_work() -> Result<(), Box<dyn std::error::Error>> {
        let dir = tempfile::tempdir()?;
        let store = QuarantineStore::open(&dir.path().join("catalog.db"))?;

        let h1 = "a".repeat(64);
        let h2 = "b".repeat(64);
        let csv = format!(
            "hash_hex,algorithm,classification,label\n# comment\n{h1},sha256,allow,Trusted Tool\n{h2},blake3,block,Trojan.Demo\n"
        );
        let (rows, skipped) = parse_reputation_csv(&csv)?;
        assert_eq!(skipped, 2);
        let summary = store.import_reputation_batch(&rows)?;
        assert_eq!(summary.imported, 2);

        assert_eq!(store.list_reputation(None)?.len(), 2);
        assert_eq!(store.list_reputation(Some("allow"))?.len(), 1);
        assert_eq!(store.list_reputation(Some("block"))?.len(), 1);

        assert!(store.remove_reputation(&h1)?);
        assert!(!store.remove_reputation(&h1)?);
        assert_eq!(store.list_reputation(None)?.len(), 1);

        // JSON import & validation rejection on malformed hash.
        let h3 = "c".repeat(64);
        let json = format!(
            r#"[{{"hash_hex":"{h3}","algorithm":"sha256","classification":"block","label":"Ransom.Json"}}]"#
        );
        let json_rows = parse_reputation_json(&json)?;
        assert_eq!(store.import_reputation_batch(&json_rows)?.imported, 1);
        assert_eq!(store.list_reputation(Some("block"))?.len(), 2);

        let bad_rows = vec![HashImportRow {
            hash_hex: "not_a_64_char_hash".to_string(),
            algorithm: "sha256".to_string(),
            classification: "block".to_string(),
            label: "Bad".to_string(),
        }];
        assert!(matches!(
            store.import_reputation_batch(&bad_rows),
            Err(QuarantineError::InvalidInput(_))
        ));

        // Trusted signer lifecycle & TrustedSignerLookup integration.
        let thumb = "d".repeat(64);
        assert!(!store.is_trusted_thumbprint(&thumb)?);
        let entry = store.upsert_trusted_signer(&thumb, "Aegis Verified Vendor")?;
        assert_eq!(entry.thumbprint_sha256, thumb);
        assert!(store.is_trusted_thumbprint(&thumb.to_ascii_uppercase())?);
        assert_eq!(store.list_trusted_signers()?.len(), 1);
        assert!(store.remove_trusted_signer(&thumb)?);
        assert!(!store.is_trusted_thumbprint(&thumb)?);
        Ok(())
    }

    #[test]
    fn automatic_sqlite_migrations_upgrade_legacy_db_and_reject_future_schema()
    -> Result<(), Box<dyn std::error::Error>> {
        let dir = tempfile::tempdir()?;
        let legacy_path = dir.path().join("legacy_catalog.db");

        // Simulate a v0.x database (user_version = 0) with an existing hash_reputation row.
        {
            let raw_conn = Connection::open(&legacy_path)?;
            raw_conn.execute_batch(
                "CREATE TABLE hash_reputation (
                    hash_hex        TEXT PRIMARY KEY,
                    algorithm       TEXT NOT NULL,
                    classification  TEXT NOT NULL,
                    label           TEXT NOT NULL,
                    updated_at      TEXT NOT NULL
                );",
            )?;
            let legacy_hash = "e".repeat(64);
            raw_conn.execute(
                "INSERT INTO hash_reputation (hash_hex, algorithm, classification, label, updated_at)
                 VALUES (?1, 'sha256', 'block', 'LegacyThreat', '2026-01-01T00:00:00Z')",
                params![legacy_hash],
            )?;
        }

        // Opening via QuarantineStore automatically upgrades v0 -> v2 preserving legacy data.
        let store = QuarantineStore::open(&legacy_path)?;
        assert_eq!(store.schema_version()?, CURRENT_SQLITE_SCHEMA_VERSION);
        let applied = store.applied_migrations()?;
        assert_eq!(applied.len(), 2);
        assert_eq!(applied[0].name, "001_initial_tables");
        assert_eq!(applied[1].name, "002_v1_lts_composite_indices");

        let preserved = store.list_reputation(Some("block"))?;
        assert_eq!(preserved.len(), 1);
        assert_eq!(preserved[0].label, "LegacyThreat");
        drop(store);

        // Simulate a future schema (user_version = 99) -> must fail cleanly without corruption.
        {
            let raw_conn = Connection::open(&legacy_path)?;
            raw_conn.pragma_update(None, "user_version", 99i64)?;
        }
        assert!(matches!(
            QuarantineStore::open(&legacy_path),
            Err(QuarantineError::SchemaVersionUnsupported {
                found: 99,
                supported: CURRENT_SQLITE_SCHEMA_VERSION,
            })
        ));
        Ok(())
    }
}
