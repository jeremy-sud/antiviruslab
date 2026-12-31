//! Single-pass cryptographic hashing (`SHA-256`, `BLAKE3`) and Shannon entropy calculation.
//!
//! All metrics are computed simultaneously in one streaming pass over the input
//! bytes to avoid redundant disk reads or buffer traversals.

use std::fs::File;
use std::io::{BufReader, Read};
use std::path::Path;

use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};

use crate::error::{EngineError, EngineResult};

/// Streaming chunk size (64 KiB) used for file and reader analysis.
const STREAM_BUFFER_SIZE: usize = 64 * 1024;

/// Cryptographic digests, byte size, and Shannon entropy of an analyzed artifact.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct FileMetrics {
    /// Total number of bytes processed.
    pub size_bytes: u64,
    /// Lowercase hexadecimal SHA-256 digest (64 characters).
    pub sha256: String,
    /// Lowercase hexadecimal BLAKE3 digest (64 characters).
    pub blake3: String,
    /// Shannon entropy in bits per byte, bounded in `[0.0, 8.0]`.
    pub shannon_entropy: f64,
}

/// Single-pass streaming accumulator for `SHA-256`, `BLAKE3`, and Shannon entropy.
///
/// Feed chunks via [`SinglePassAnalyzer::update`] and finalize with
/// [`SinglePassAnalyzer::finalize`].
///
/// Complexity:
/// - Time: $O(n)$ where $n$ is the total number of bytes fed.
/// - Space: $O(1)$ fixed memory (hash states plus a 256-entry `u64` byte histogram).
#[derive(Debug, Clone)]
pub struct SinglePassAnalyzer {
    sha256: Sha256,
    blake3: blake3::Hasher,
    byte_counts: [u64; 256],
    total_bytes: u64,
}

impl Default for SinglePassAnalyzer {
    fn default() -> Self {
        Self::new()
    }
}

impl SinglePassAnalyzer {
    /// Creates a fresh single-pass analyzer initialized to zero state.
    ///
    /// Complexity: $O(1)$ time and $O(1)$ space.
    pub fn new() -> Self {
        Self {
            sha256: Sha256::new(),
            blake3: blake3::Hasher::new(),
            byte_counts: [0u64; 256],
            total_bytes: 0,
        }
    }

    /// Feeds a chunk of bytes into SHA-256, BLAKE3, and the byte frequency histogram
    /// in a single pass.
    ///
    /// Complexity: $O(|chunk|)$ time and $O(1)$ space.
    pub fn update(&mut self, chunk: &[u8]) {
        if chunk.is_empty() {
            return;
        }
        self.sha256.update(chunk);
        self.blake3.update(chunk);
        for &byte in chunk {
            self.byte_counts[usize::from(byte)] =
                self.byte_counts[usize::from(byte)].saturating_add(1);
        }
        self.total_bytes = self.total_bytes.saturating_add(chunk.len() as u64);
    }

    /// Finalizes all accumulators and returns [`FileMetrics`].
    ///
    /// Complexity: $O(1)$ time (fixed 256-bucket entropy summation) and $O(1)$ space.
    pub fn finalize(self) -> FileMetrics {
        let sha256_bytes = self.sha256.finalize();
        let blake3_hash = self.blake3.finalize();
        let entropy = entropy_from_histogram(&self.byte_counts, self.total_bytes);

        FileMetrics {
            size_bytes: self.total_bytes,
            sha256: hex::encode(sha256_bytes),
            blake3: blake3_hash.to_hex().to_string(),
            shannon_entropy: entropy,
        }
    }

    /// Analyzes an in-memory byte slice in a single pass.
    ///
    /// Complexity: $O(|data|)$ time and $O(1)$ auxiliary space.
    pub fn analyze_bytes(data: &[u8]) -> FileMetrics {
        let mut analyzer = Self::new();
        analyzer.update(data);
        analyzer.finalize()
    }

    /// Streams bytes from `reader` in 64 KiB chunks, computing all metrics in one pass.
    ///
    /// If `max_bytes` is `Some(limit)` and the stream yields more than `limit` bytes,
    /// returns [`EngineError::ResourceLimitExceeded`] immediately without reading further.
    ///
    /// Complexity: $O(n)$ time and $O(1)$ space (fixed 64 KiB buffer).
    pub fn analyze_reader<R: Read>(
        reader: &mut R,
        max_bytes: Option<u64>,
    ) -> EngineResult<FileMetrics> {
        let mut analyzer = Self::new();
        let mut buf = [0u8; STREAM_BUFFER_SIZE];

        loop {
            let read_len = reader.read(&mut buf).map_err(EngineError::io)?;
            if read_len == 0 {
                break;
            }

            let next_total = analyzer.total_bytes.saturating_add(read_len as u64);
            if let Some(limit) = max_bytes
                && next_total > limit
            {
                return Err(EngineError::ResourceLimitExceeded {
                    resource: "max_file_size".to_string(),
                    limit,
                    actual: next_total,
                });
            }

            analyzer.update(&buf[..read_len]);
        }

        Ok(analyzer.finalize())
    }

    /// Opens `path` and computes single-pass metrics while enforcing an optional byte limit.
    ///
    /// Complexity: $O(n)$ time and $O(1)$ space.
    pub fn analyze_file(path: &Path, max_bytes: Option<u64>) -> EngineResult<FileMetrics> {
        let file = File::open(path).map_err(|err| EngineError::io_with_path(path, err))?;
        let mut reader = BufReader::with_capacity(STREAM_BUFFER_SIZE, file);
        Self::analyze_reader(&mut reader, max_bytes).map_err(|err| match err {
            EngineError::Io { source, .. } => EngineError::io_with_path(path, source),
            other => other,
        })
    }
}

/// Computes Shannon entropy (in bits per byte, `[0.0, 8.0]`) for an arbitrary byte slice.
///
/// Returns `0.0` for empty slices or constant byte buffers.
///
/// Complexity: $O(|data|)$ time and $O(1)$ space.
pub fn shannon_entropy(data: &[u8]) -> f64 {
    if data.is_empty() {
        return 0.0;
    }
    let mut counts = [0u64; 256];
    for &byte in data {
        counts[usize::from(byte)] = counts[usize::from(byte)].saturating_add(1);
    }
    entropy_from_histogram(&counts, data.len() as u64)
}

/// Computes Shannon entropy from a pre-populated 256-bin byte frequency histogram.
///
/// Complexity: $O(1)$ time (256 iterations) and $O(1)$ space.
fn entropy_from_histogram(counts: &[u64; 256], total: u64) -> f64 {
    if total == 0 {
        return 0.0;
    }
    let total_f = total as f64;
    let mut entropy = 0.0_f64;

    for &count in counts {
        if count > 0 {
            let p = (count as f64) / total_f;
            entropy -= p * p.log2();
        }
    }

    // Clamp tiny floating-point rounding drift to the mathematically valid [0.0, 8.0] range.
    entropy.clamp(0.0, 8.0)
}

#[cfg(test)]
mod tests {
    use super::*;

    const EICAR: &[u8] = b"X5O!P%@AP[4\\PZX54(P^)7CC)7}$EICAR-STANDARD-ANTIVIRUS-TEST-FILE!$H+H*";

    #[test]
    fn eicar_sha256_and_blake3_single_pass() {
        let metrics = SinglePassAnalyzer::analyze_bytes(EICAR);
        assert_eq!(metrics.size_bytes, 68);
        assert_eq!(
            metrics.sha256,
            "275a021bbfb6489e54d471899f7db9d1663fc695ec2fe2a2c4538aabf651fd0f"
        );
        assert_eq!(metrics.blake3.len(), 64);
        assert!(metrics.shannon_entropy > 4.0 && metrics.shannon_entropy < 6.0);
    }

    #[test]
    fn entropy_edge_cases() {
        assert_eq!(shannon_entropy(&[]), 0.0);
        assert_eq!(shannon_entropy(&[0x41; 4096]), 0.0);

        let mut uniform = Vec::with_capacity(4096);
        for _ in 0..16 {
            for b in 0u8..=255u8 {
                uniform.push(b);
            }
        }
        let entropy = shannon_entropy(&uniform);
        assert!((entropy - 8.0).abs() < 1e-12);
    }

    #[test]
    fn streaming_matches_slice_analysis_and_enforces_limit() -> EngineResult<()> {
        let payload = vec![0xABu8; 1024];
        let mut cursor = std::io::Cursor::new(&payload);
        let streamed = SinglePassAnalyzer::analyze_reader(&mut cursor, Some(2048))?;
        let direct = SinglePassAnalyzer::analyze_bytes(&payload);
        assert_eq!(streamed, direct);

        let mut limited_cursor = std::io::Cursor::new(&payload);
        let err = SinglePassAnalyzer::analyze_reader(&mut limited_cursor, Some(512));
        assert!(matches!(
            err,
            Err(EngineError::ResourceLimitExceeded { .. })
        ));
        Ok(())
    }
}
