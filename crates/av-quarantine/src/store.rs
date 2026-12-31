//! SQLite WAL persistence for quarantine metadata, Layer 1 hash reputation,
//! and structured scan telemetry events.
//!
//! Uses `rusqlite` with `bundled` SQLite in Write-Ahead Logging (`WAL`) mode
//! for concurrent readers and crash-safe metadata updates.

use std::path::Path;
use std::sync::Mutex;

use av_core::{EngineError, EngineResult, HashReputation, HashReputationLookup, ScanReport};
use chrono::Utc;
use rusqlite::{Connection, OptionalExtension, params};
use serde::{Deserialize, Serialize};
use tracing::debug;

use crate::error::{QuarantineError, QuarantineResult};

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
        let conn = Connection::open(db_path)?;
        configure_and_migrate(&conn)?;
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
        let conn = self
            .conn
            .lock()
            .map_err(|_| QuarantineError::LockPoisoned)?;
        let mut stmt = conn.prepare(
            "SELECT id, target, sha256, verdict, score, threat_name, recorded_at
             FROM scan_telemetry
             ORDER BY id DESC
             LIMIT ?1",
        )?;
        let rows = stmt.query_map(params![limit as i64], |row| {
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

fn configure_and_migrate(conn: &Connection) -> QuarantineResult<()> {
    conn.pragma_update(None, "journal_mode", "WAL")?;
    conn.pragma_update(None, "synchronous", "FULL")?;
    conn.pragma_update(None, "foreign_keys", "ON")?;
    conn.pragma_update(None, "busy_timeout", 5000i64)?;

    conn.execute_batch(
        "CREATE TABLE IF NOT EXISTS quarantine_entries (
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
            ON scan_telemetry (sha256);",
    )?;
    Ok(())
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
}
