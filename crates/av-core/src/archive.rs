//! Bounded recursive archive extraction (`ZIP`, `TAR`, `TAR.GZ`) with Anti-DoS / Zip-Bomb protection.
//!
//! Security guarantees:
//! - Hard nesting depth cap of [`MAX_ARCHIVE_DEPTH`] (`3`) levels.
//! - Per-entry and cumulative extracted byte ceilings enforced via bounded [`std::io::Read::take`].
//! - Maximum entry count limit to defeat million-empty-file archive bombs.
//! - Corrupt or truncated archives never panic; they produce structured warnings and safe errors.

use std::io::{Cursor, Read};

use flate2::read::GzDecoder;
use serde::{Deserialize, Serialize};

use crate::error::{EngineError, EngineResult};

/// Hard maximum recursive archive nesting depth mandated by Aegis security standards.
pub const MAX_ARCHIVE_DEPTH: usize = 3;

/// Default maximum uncompressed size allowed for a single extracted archive entry (32 MiB).
pub const DEFAULT_MAX_ENTRY_BYTES: u64 = 32 * 1024 * 1024;

/// Default maximum cumulative uncompressed bytes extracted across an archive tree (64 MiB).
pub const DEFAULT_MAX_TOTAL_BYTES: u64 = 64 * 1024 * 1024;

/// Default maximum number of entries extracted across an entire archive tree.
pub const DEFAULT_MAX_ENTRIES: usize = 256;

/// Recognized container archive formats supported for bounded recursive inspection.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum ArchiveKind {
    /// PKZIP container (`PK\x03\x04` or `PK\x05\x06`).
    Zip,
    /// POSIX ustar TAR archive (`ustar` at offset 257).
    Tar,
    /// Gzip-compressed stream (inspected as `tar.gz` or single compressed payload).
    Gzip,
}

/// Anti-DoS resource ceilings for recursive archive extraction.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ArchiveLimits {
    /// Maximum nesting depth allowed (clamped to `<= MAX_ARCHIVE_DEPTH`).
    pub max_depth: usize,
    /// Maximum uncompressed bytes allowed per individual archive member.
    pub max_entry_bytes: u64,
    /// Maximum cumulative uncompressed bytes allowed across all extracted members.
    pub max_total_bytes: u64,
    /// Maximum number of archive members extracted across all nesting levels.
    pub max_entries: usize,
}

impl Default for ArchiveLimits {
    fn default() -> Self {
        Self {
            max_depth: MAX_ARCHIVE_DEPTH,
            max_entry_bytes: DEFAULT_MAX_ENTRY_BYTES,
            max_total_bytes: DEFAULT_MAX_TOTAL_BYTES,
            max_entries: DEFAULT_MAX_ENTRIES,
        }
    }
}

impl ArchiveLimits {
    /// Validates and enforces the hard security ceiling on nesting depth (`<= MAX_ARCHIVE_DEPTH`).
    ///
    /// Complexity: $O(1)$ time and space.
    pub fn validated(&self) -> EngineResult<Self> {
        if self.max_depth > MAX_ARCHIVE_DEPTH {
            return Err(EngineError::InvalidConfiguration(format!(
                "archive max_depth {} exceeds hard security cap {}",
                self.max_depth, MAX_ARCHIVE_DEPTH
            )));
        }
        if self.max_entry_bytes == 0 || self.max_total_bytes == 0 || self.max_entries == 0 {
            return Err(EngineError::InvalidConfiguration(
                "archive byte and entry limits must be strictly positive".to_string(),
            ));
        }
        Ok(self.clone())
    }
}

/// A single extracted payload from an archive along with its nested virtual path.
#[derive(Debug, Clone)]
pub struct ExtractedEntry {
    /// Virtual path inside the archive hierarchy (e.g., `outer.zip!inner.zip!payload.bin`).
    pub virtual_path: String,
    /// 1-based archive nesting depth from which this entry was extracted.
    pub depth: usize,
    /// Bounded uncompressed payload bytes.
    pub data: Vec<u8>,
}

/// Result of bounded recursive archive extraction.
#[derive(Debug, Default, Clone)]
pub struct ArchiveExtractionResult {
    /// All extracted file payloads that fit within configured safety ceilings.
    pub entries: Vec<ExtractedEntry>,
    /// Non-fatal anomalies observed during extraction (corrupt members, limit hits, excess depth).
    pub warnings: Vec<String>,
    /// `true` if any anti-DoS resource ceiling (depth, per-entry size, total size, entry count) was hit.
    pub limit_triggered: bool,
}

/// Detects whether `data` starts with magic bytes of a supported archive format.
///
/// Complexity: $O(1)$ time and space.
pub fn detect_archive_kind(data: &[u8]) -> Option<ArchiveKind> {
    if data.len() >= 4 && (data.starts_with(b"PK\x03\x04") || data.starts_with(b"PK\x05\x06")) {
        return Some(ArchiveKind::Zip);
    }
    if data.len() >= 2 && data[0] == 0x1F && data[1] == 0x8B {
        return Some(ArchiveKind::Gzip);
    }
    if data.len() >= 263 && &data[257..262] == b"ustar" {
        return Some(ArchiveKind::Tar);
    }
    None
}

/// Recursively extracts archive contents up to `limits.max_depth` (hard-capped at `3`),
/// enforcing per-entry byte limits, cumulative byte limits, and entry count caps.
///
/// Malformed or truncated archives are handled gracefully without panicking and are
/// reported via [`ArchiveExtractionResult::warnings`].
///
/// Complexity: $O(\min(U, \text{max\_total\_bytes}))$ time and space, where $U$ is the total
/// uncompressed payload size.
pub fn extract_recursive(
    root_name: &str,
    data: &[u8],
    limits: &ArchiveLimits,
) -> EngineResult<ArchiveExtractionResult> {
    let validated = limits.validated()?;
    let mut state = ExtractionState {
        limits: validated,
        total_bytes: 0,
        result: ArchiveExtractionResult::default(),
    };

    if let Some(kind) = detect_archive_kind(data) {
        extract_level(root_name, data, kind, 1, &mut state);
    }

    Ok(state.result)
}

struct ExtractionState {
    limits: ArchiveLimits,
    total_bytes: u64,
    result: ArchiveExtractionResult,
}

impl ExtractionState {
    /// Computes the maximum bytes still permitted for the next single extraction read.
    fn remaining_budget(&self) -> u64 {
        let remaining_total = self.limits.max_total_bytes.saturating_sub(self.total_bytes);
        remaining_total.min(self.limits.max_entry_bytes)
    }

    /// Reads at most `budget` bytes from `reader`, returning `Ok(None)` if the stream
    /// overflows the budget (marking `limit_triggered = true`).
    fn read_bounded<R: Read>(
        &mut self,
        reader: &mut R,
        virtual_path: &str,
    ) -> Result<Option<Vec<u8>>, std::io::Error> {
        let budget = self.remaining_budget();
        if budget == 0 {
            self.result.limit_triggered = true;
            self.result.warnings.push(format!(
                "archive total extraction budget ({} bytes) exhausted before '{virtual_path}'",
                self.limits.max_total_bytes
            ));
            return Ok(None);
        }

        let probe_limit = budget.saturating_add(1);
        let mut buf = Vec::new();
        let mut limited = reader.take(probe_limit);
        limited.read_to_end(&mut buf)?;

        if (buf.len() as u64) > budget {
            self.result.limit_triggered = true;
            self.result.warnings.push(format!(
                "archive member '{virtual_path}' exceeded extraction limit ({budget} bytes); aborted (possible zip bomb)"
            ));
            return Ok(None);
        }

        self.total_bytes = self.total_bytes.saturating_add(buf.len() as u64);
        Ok(Some(buf))
    }

    /// Registers an extracted payload and recursively expands it if it is itself an archive.
    fn record_and_recurse(&mut self, virtual_path: String, depth: usize, data: Vec<u8>) {
        if self.result.entries.len() >= self.limits.max_entries {
            self.result.limit_triggered = true;
            self.result.warnings.push(format!(
                "archive entry limit ({}) reached at '{virtual_path}'",
                self.limits.max_entries
            ));
            return;
        }

        let nested_kind = detect_archive_kind(&data);
        self.result.entries.push(ExtractedEntry {
            virtual_path: virtual_path.clone(),
            depth,
            data,
        });

        if let Some(kind) = nested_kind {
            let next_depth = depth.saturating_add(1);
            if next_depth > self.limits.max_depth {
                self.result.limit_triggered = true;
                self.result.warnings.push(format!(
                    "nested archive '{virtual_path}' exceeds maximum nesting depth ({})",
                    self.limits.max_depth
                ));
                return;
            }
            if let Some(last) = self.result.entries.last() {
                let nested_bytes = last.data.clone();
                extract_level(&virtual_path, &nested_bytes, kind, next_depth, self);
            }
        }
    }
}

fn extract_level(
    parent_path: &str,
    data: &[u8],
    kind: ArchiveKind,
    depth: usize,
    state: &mut ExtractionState,
) {
    match kind {
        ArchiveKind::Zip => extract_zip(parent_path, data, depth, state),
        ArchiveKind::Tar => extract_tar(parent_path, data, depth, state),
        ArchiveKind::Gzip => extract_gzip(parent_path, data, depth, state),
    }
}

fn extract_zip(parent_path: &str, data: &[u8], depth: usize, state: &mut ExtractionState) {
    let cursor = Cursor::new(data);
    let mut archive = match zip::ZipArchive::new(cursor) {
        Ok(archive) => archive,
        Err(err) => {
            state
                .result
                .warnings
                .push(format!("corrupt or unsupported zip '{parent_path}': {err}"));
            return;
        }
    };

    let count = archive.len();
    for idx in 0..count {
        if state.result.entries.len() >= state.limits.max_entries {
            state.result.limit_triggered = true;
            state.result.warnings.push(format!(
                "zip '{parent_path}' exceeded max entry count ({})",
                state.limits.max_entries
            ));
            break;
        }

        let mut member = match archive.by_index(idx) {
            Ok(file) => file,
            Err(err) => {
                state.result.warnings.push(format!(
                    "failed to open zip member #{idx} in '{parent_path}': {err}"
                ));
                continue;
            }
        };

        if member.is_dir() {
            continue;
        }

        let member_name = match member.name() {
            Ok(name) => sanitize_member_name(name.as_ref()),
            Err(_) => format!("entry_{idx}"),
        };
        let virtual_path = format!("{parent_path}!{member_name}");

        // Fast header-based rejection before reading a single decompressed byte.
        let declared_size = member.size();
        if declared_size > state.limits.max_entry_bytes
            || state.total_bytes.saturating_add(declared_size) > state.limits.max_total_bytes
        {
            state.result.limit_triggered = true;
            state.result.warnings.push(format!(
                "zip member '{virtual_path}' declares {declared_size} uncompressed bytes, exceeding safety limit"
            ));
            continue;
        }

        match state.read_bounded(&mut member, &virtual_path) {
            Ok(Some(bytes)) => state.record_and_recurse(virtual_path, depth, bytes),
            Ok(None) => break,
            Err(err) => {
                state.result.warnings.push(format!(
                    "failed decompressing zip member '{virtual_path}': {err}"
                ));
            }
        }
    }
}

fn extract_tar(parent_path: &str, data: &[u8], depth: usize, state: &mut ExtractionState) {
    let cursor = Cursor::new(data);
    let mut archive = tar::Archive::new(cursor);
    let entries = match archive.entries() {
        Ok(entries) => entries,
        Err(err) => {
            state
                .result
                .warnings
                .push(format!("corrupt tar '{parent_path}': {err}"));
            return;
        }
    };

    for (idx, entry_res) in entries.enumerate() {
        if state.result.entries.len() >= state.limits.max_entries {
            state.result.limit_triggered = true;
            state.result.warnings.push(format!(
                "tar '{parent_path}' exceeded max entry count ({})",
                state.limits.max_entries
            ));
            break;
        }

        let mut entry = match entry_res {
            Ok(entry) => entry,
            Err(err) => {
                state.result.warnings.push(format!(
                    "corrupt tar member #{idx} in '{parent_path}': {err}"
                ));
                break;
            }
        };

        if !entry.header().entry_type().is_file() {
            continue;
        }

        let member_name = entry
            .path()
            .map(|p| sanitize_member_name(&p.to_string_lossy()))
            .unwrap_or_else(|_| format!("entry_{idx}"));
        let virtual_path = format!("{parent_path}!{member_name}");

        match state.read_bounded(&mut entry, &virtual_path) {
            Ok(Some(bytes)) => state.record_and_recurse(virtual_path, depth, bytes),
            Ok(None) => break,
            Err(err) => {
                state
                    .result
                    .warnings
                    .push(format!("failed reading tar member '{virtual_path}': {err}"));
            }
        }
    }
}

fn extract_gzip(parent_path: &str, data: &[u8], depth: usize, state: &mut ExtractionState) {
    let mut decoder = GzDecoder::new(Cursor::new(data));
    let virtual_path = format!("{parent_path}!<gunzip>");

    match state.read_bounded(&mut decoder, &virtual_path) {
        Ok(Some(decompressed)) => {
            // If the decompressed stream is a TAR archive, expand it at the same depth
            // so `.tar.gz` counts as a single archive layer rather than two.
            if detect_archive_kind(&decompressed) == Some(ArchiveKind::Tar) {
                extract_tar(parent_path, &decompressed, depth, state);
            } else {
                state.record_and_recurse(virtual_path, depth, decompressed);
            }
        }
        Ok(None) => {}
        Err(err) => {
            state
                .result
                .warnings
                .push(format!("corrupt gzip '{parent_path}': {err}"));
        }
    }
}

/// Normalizes archive member names for safe logging/reporting without path traversal artifacts.
fn sanitize_member_name(name: &str) -> String {
    name.replace(['\0', '\r', '\n'], "_")
        .trim_start_matches('/')
        .to_string()
}

#[cfg(test)]
mod tests {
    use std::io::Write;

    use super::*;

    fn build_zip(entries: &[(&str, &[u8])]) -> Result<Vec<u8>, Box<dyn std::error::Error>> {
        let mut cursor = Cursor::new(Vec::new());
        {
            let mut writer = zip::ZipWriter::new(&mut cursor);
            let options = zip::write::SimpleFileOptions::default()
                .compression_method(zip::CompressionMethod::Deflated);
            for (name, content) in entries {
                writer.start_file(*name, options)?;
                writer.write_all(content)?;
            }
            writer.finish()?;
        }
        Ok(cursor.into_inner())
    }

    #[test]
    fn enforces_max_nesting_depth_of_three() -> Result<(), Box<dyn std::error::Error>> {
        let level4 = build_zip(&[("deep.txt", b"depth4")])?;
        let level3 = build_zip(&[("l4.zip", &level4)])?;
        let level2 = build_zip(&[("l3.zip", &level3)])?;
        let level1 = build_zip(&[("l2.zip", &level2)])?;

        let result = extract_recursive("l1.zip", &level1, &ArchiveLimits::default())?;
        assert!(result.limit_triggered);
        // Should extract l2.zip (depth 1), l3.zip (depth 2), l4.zip (depth 3), and stop before depth 4.
        assert!(result.entries.iter().all(|e| e.depth <= MAX_ARCHIVE_DEPTH));
        assert!(
            !result
                .entries
                .iter()
                .any(|e| e.virtual_path.ends_with("deep.txt"))
        );
        Ok(())
    }

    #[test]
    fn halts_zip_bomb_exceeding_byte_budget() -> Result<(), Box<dyn std::error::Error>> {
        let huge_zeros = vec![0u8; 256 * 1024];
        let bomb = build_zip(&[("zeros.bin", &huge_zeros)])?;

        let limits = ArchiveLimits {
            max_depth: 3,
            max_entry_bytes: 16 * 1024,
            max_total_bytes: 32 * 1024,
            max_entries: 16,
        };
        let result = extract_recursive("bomb.zip", &bomb, &limits)?;
        assert!(result.limit_triggered);
        assert!(result.entries.is_empty());
        assert!(!result.warnings.is_empty());
        Ok(())
    }

    #[test]
    fn handles_corrupt_zip_without_panicking() -> EngineResult<()> {
        let corrupt = b"PK\x03\x04corrupted_truncated_zip_header";
        let result = extract_recursive("corrupt.zip", corrupt, &ArchiveLimits::default())?;
        assert!(result.entries.is_empty());
        assert!(!result.warnings.is_empty());
        Ok(())
    }
}
