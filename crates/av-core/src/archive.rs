//! Bounded recursive archive extraction (`ZIP`, `TAR`, `TAR.GZ`, `XZ`/`TAR.XZ`, `BZIP2`/`TAR.BZ2`, `7z`)
//! with Anti-DoS / Zip-Bomb protection.
//!
//! Security guarantees:
//! - Hard nesting depth cap of [`MAX_ARCHIVE_DEPTH`] (`3`) levels.
//! - Per-entry and cumulative extracted byte ceilings enforced via bounded [`std::io::Read::take`].
//! - Dictionary memory ceilings (`64 MiB`) on LZMA2 / XZ / 7z decoders to stop memory-bomb headers.
//! - Maximum entry count limit to defeat million-empty-file archive bombs.
//! - Corrupt or truncated archives never panic; they produce structured warnings and safe errors.

use std::io::{Cursor, Read};

use bzip2_rs::DecoderReader as Bz2Decoder;
use flate2::read::GzDecoder;
use lzma_rust2::XzReader;
use serde::{Deserialize, Serialize};
use sevenz_rust2::{ArchiveReader as SevenZReader, EntryDecision, Password as SevenZPassword};

use crate::error::{EngineError, EngineResult};

/// Hard maximum recursive archive nesting depth mandated by Aegis security standards.
pub const MAX_ARCHIVE_DEPTH: usize = 3;

/// Default maximum uncompressed size allowed for a single extracted archive entry (32 MiB).
pub const DEFAULT_MAX_ENTRY_BYTES: u64 = 32 * 1024 * 1024;

/// Default maximum cumulative uncompressed bytes extracted across an archive tree (64 MiB).
pub const DEFAULT_MAX_TOTAL_BYTES: u64 = 64 * 1024 * 1024;

/// Default maximum number of entries extracted across an entire archive tree.
pub const DEFAULT_MAX_ENTRIES: usize = 256;

/// Memory ceiling in KiB applied to LZMA2/XZ and 7z decoder dictionaries (64 MiB).
const DECODER_MEMORY_LIMIT_KB: usize = 64 * 1024;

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
    /// XZ / LZMA2 compressed stream (inspected as `tar.xz` or single compressed payload).
    Xz,
    /// BZIP2 compressed stream (inspected as `tar.bz2` or single compressed payload).
    Bzip2,
    /// 7-Zip (`7z`) container archive (`37 7A BC AF 27 1C`).
    SevenZip,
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
    if data.len() >= 6 && data.starts_with(&[0x37, 0x7A, 0xBC, 0xAF, 0x27, 0x1C]) {
        return Some(ArchiveKind::SevenZip);
    }
    if data.len() >= 6 && data.starts_with(&[0xFD, b'7', b'z', b'X', b'Z', 0x00]) {
        return Some(ArchiveKind::Xz);
    }
    if data.len() >= 4 && data.starts_with(b"BZh") && (b'1'..=b'9').contains(&data[3]) {
        return Some(ArchiveKind::Bzip2);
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
/// enforcing per-entry byte limits, cumulative byte limits, decoder memory limits, and entry count caps.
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
    /// Upper bound on total archive headers (including empty directories/metadata entries)
    /// inspected at a single archive level to defeat million-directory header-flood DoS (`AUDIT-003`).
    fn max_headers_per_level(&self) -> usize {
        self.limits.max_entries.saturating_mul(8).max(64)
    }

    fn remaining_budget(&self) -> u64 {
        let remaining_total = self.limits.max_total_bytes.saturating_sub(self.total_bytes);
        remaining_total.min(self.limits.max_entry_bytes)
    }

    fn read_bounded<R: Read + ?Sized>(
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
        ArchiveKind::Gzip => extract_single_stream(
            parent_path,
            "<gunzip>",
            "gzip",
            GzDecoder::new(Cursor::new(data)),
            depth,
            state,
        ),
        ArchiveKind::Xz => extract_single_stream(
            parent_path,
            "<unxz>",
            "xz",
            XzReader::new_mem_limit(Cursor::new(data), true, DECODER_MEMORY_LIMIT_KB as u32),
            depth,
            state,
        ),
        ArchiveKind::Bzip2 => extract_single_stream(
            parent_path,
            "<bunzip2>",
            "bzip2",
            Bz2Decoder::new(Cursor::new(data)),
            depth,
            state,
        ),
        ArchiveKind::SevenZip => extract_sevenz(parent_path, data, depth, state),
    }
}

fn extract_single_stream<R: Read>(
    parent_path: &str,
    virtual_suffix: &str,
    codec_label: &str,
    mut decoder: R,
    depth: usize,
    state: &mut ExtractionState,
) {
    let virtual_path = format!("{parent_path}!{virtual_suffix}");
    match state.read_bounded(&mut decoder, &virtual_path) {
        Ok(Some(decompressed)) => {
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
                .push(format!("corrupt {codec_label} '{parent_path}': {err}"));
        }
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
    let max_headers = state.max_headers_per_level();
    for idx in 0..count {
        if idx >= max_headers {
            state.result.limit_triggered = true;
            state.result.warnings.push(format!(
                "zip '{parent_path}' exceeded max header inspection limit ({max_headers})"
            ));
            break;
        }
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

fn extract_sevenz(parent_path: &str, data: &[u8], depth: usize, state: &mut ExtractionState) {
    let cursor = Cursor::new(data);
    let mut reader = match SevenZReader::new_with_memory_limit(
        cursor,
        SevenZPassword::empty(),
        DECODER_MEMORY_LIMIT_KB,
    ) {
        Ok(r) => r,
        Err(err) => {
            state
                .result
                .warnings
                .push(format!("corrupt or unsupported 7z '{parent_path}': {err}"));
            return;
        }
    };

    let mut extracted_batch: Vec<(String, Vec<u8>)> = Vec::new();
    let max_headers = state.max_headers_per_level();
    let mut headers_seen = 0usize;
    let res = reader.for_each_entries_with_decision(|entry, entry_reader| {
        headers_seen = headers_seen.saturating_add(1);
        if headers_seen > max_headers {
            state.result.limit_triggered = true;
            state.result.warnings.push(format!(
                "7z '{parent_path}' exceeded max header inspection limit ({max_headers})"
            ));
            return Ok(EntryDecision::Stop);
        }
        if entry.is_directory() {
            return Ok(EntryDecision::Continue);
        }
        if state.result.entries.len() + extracted_batch.len() >= state.limits.max_entries {
            state.result.limit_triggered = true;
            state.result.warnings.push(format!(
                "7z '{parent_path}' exceeded max entry count ({})",
                state.limits.max_entries
            ));
            return Ok(EntryDecision::Stop);
        }

        let member_name = sanitize_member_name(entry.name());
        let virtual_path = format!("{parent_path}!{member_name}");

        let declared_size = entry.size();
        if declared_size > state.limits.max_entry_bytes
            || state.total_bytes.saturating_add(declared_size) > state.limits.max_total_bytes
        {
            state.result.limit_triggered = true;
            state.result.warnings.push(format!(
                "7z member '{virtual_path}' declares {declared_size} uncompressed bytes, exceeding safety limit"
            ));
            return Ok(EntryDecision::Stop);
        }

        match state.read_bounded(entry_reader, &virtual_path) {
            Ok(Some(bytes)) => {
                extracted_batch.push((virtual_path, bytes));
                Ok(EntryDecision::Continue)
            }
            Ok(None) => Ok(EntryDecision::Stop),
            Err(err) => {
                state.result.warnings.push(format!(
                    "failed decompressing 7z member '{virtual_path}': {err}"
                ));
                Ok(EntryDecision::Stop)
            }
        }
    });

    if let Err(err) = res {
        state
            .result
            .warnings
            .push(format!("error iterating 7z archive '{parent_path}': {err}"));
    }

    for (virtual_path, bytes) in extracted_batch {
        state.record_and_recurse(virtual_path, depth, bytes);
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

    let max_headers = state.max_headers_per_level();
    for (idx, entry_res) in entries.enumerate() {
        if idx >= max_headers {
            state.result.limit_triggered = true;
            state.result.warnings.push(format!(
                "tar '{parent_path}' exceeded max header inspection limit ({max_headers})"
            ));
            break;
        }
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

fn sanitize_member_name(name: &str) -> String {
    name.replace(['\0', '\r', '\n'], "_")
        .trim_start_matches('/')
        .to_string()
}

#[cfg(test)]
mod tests {
    use std::io::Write;

    use lzma_rust2::{XzOptions, XzWriter};
    use sevenz_rust2::{ArchiveEntry as SevenZEntry, ArchiveWriter as SevenZWriter};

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
    fn extracts_xz_and_7z_and_handles_corrupt_bzip2_safely()
    -> Result<(), Box<dyn std::error::Error>> {
        // 1. XZ compression + extraction
        let payload = b"X5O!P%@AP[4\\PZX54(P^)7CC)7}$EICAR-STANDARD-ANTIVIRUS-TEST-FILE!$H+H*";
        let mut xz_writer = XzWriter::new(Vec::new(), XzOptions::with_preset(1))?;
        xz_writer.write_all(payload)?;
        let xz_bytes = xz_writer.finish()?;
        assert_eq!(detect_archive_kind(&xz_bytes), Some(ArchiveKind::Xz));

        let xz_res = extract_recursive("sample.xz", &xz_bytes, &ArchiveLimits::default())?;
        assert_eq!(xz_res.entries.len(), 1);
        assert_eq!(xz_res.entries[0].data.as_slice(), payload);

        // 2. 7z compression + bounded extraction
        let mut sz_cursor = Cursor::new(Vec::new());
        {
            let mut sz_writer = SevenZWriter::new(&mut sz_cursor)?;
            let entry = SevenZEntry::new_file("eicar.txt");
            sz_writer.push_archive_entry(entry, Some(Cursor::new(payload)))?;
            sz_writer.finish()?;
        }
        let sz_bytes = sz_cursor.into_inner();
        assert_eq!(detect_archive_kind(&sz_bytes), Some(ArchiveKind::SevenZip));

        let sz_res = extract_recursive("sample.7z", &sz_bytes, &ArchiveLimits::default())?;
        assert_eq!(sz_res.entries.len(), 1);
        assert_eq!(sz_res.entries[0].data.as_slice(), payload);
        assert!(sz_res.entries[0].virtual_path.ends_with("eicar.txt"));

        // 3. Valid minimal bzip2 stream encoding "hello" (41 bytes)
        let valid_bz2: &[u8] = &[
            0x42, 0x5A, 0x68, 0x39, 0x31, 0x41, 0x59, 0x26, 0x53, 0x59, 0x19, 0x31, 0x65, 0x3D,
            0x00, 0x00, 0x00, 0x81, 0x00, 0x02, 0x44, 0xA0, 0x00, 0x21, 0x9A, 0x68, 0x33, 0x4D,
            0x07, 0x33, 0x8B, 0xB9, 0x22, 0x9C, 0x28, 0x48, 0x0C, 0x98, 0xB2, 0x9E, 0x80,
        ];
        assert_eq!(detect_archive_kind(valid_bz2), Some(ArchiveKind::Bzip2));
        let bz2_res = extract_recursive("hello.bz2", valid_bz2, &ArchiveLimits::default())?;
        assert_eq!(bz2_res.entries.len(), 1);
        assert_eq!(bz2_res.entries[0].data.as_slice(), b"hello");

        // 4. Corrupt streams must never panic
        for (name, bytes) in [
            ("corrupt.zip", b"PK\x03\x04broken".as_slice()),
            ("corrupt.xz", &[0xFD, b'7', b'z', b'X', b'Z', 0x00, 0xFF]),
            ("corrupt.bz2", b"BZh9corrupted_stream"),
            ("corrupt.7z", &[0x37, 0x7A, 0xBC, 0xAF, 0x27, 0x1C, 0x00]),
        ] {
            let res = extract_recursive(name, bytes, &ArchiveLimits::default())?;
            assert!(res.entries.is_empty());
            assert!(!res.warnings.is_empty());
        }
        Ok(())
    }

    #[test]
    fn audit_halts_empty_directory_header_flood_zip_dos() -> Result<(), Box<dyn std::error::Error>>
    {
        let mut cursor = Cursor::new(Vec::new());
        {
            let mut writer = zip::ZipWriter::new(&mut cursor);
            let opts = zip::write::SimpleFileOptions::default();
            for i in 0..80 {
                writer.add_directory(format!("dir_{i:03}/"), opts)?;
            }
            writer.finish()?;
        }
        let limits = ArchiveLimits {
            max_depth: 3,
            max_entry_bytes: 1024,
            max_total_bytes: 4096,
            max_entries: 4, // max_headers_per_level = max(4*8, 64) = 64 < 80 directories
        };
        let res = extract_recursive("dir_flood.zip", &cursor.into_inner(), &limits)?;
        assert!(res.limit_triggered);
        assert!(
            res.warnings
                .iter()
                .any(|w| w.contains("max header inspection limit"))
        );
        Ok(())
    }
}
