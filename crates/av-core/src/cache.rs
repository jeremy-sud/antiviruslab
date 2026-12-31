//! Bounded, thread-safe in-memory LRU verdict cache keyed by filesystem identity
//! (`path`, `size`, `mtime`, `device`, `inode`) and rule generation.
//!
//! Avoids redundant YARA-X, hashing, and binary inspection of immutable files under
//! high I/O workloads while automatically invalidating entries on file modification
//! or YARA-X rule reload.

use std::collections::{BTreeMap, HashMap};
use std::fs::Metadata;
use std::path::{Path, PathBuf};
use std::sync::Mutex;
use std::time::UNIX_EPOCH;

use serde::{Deserialize, Serialize};

use crate::pipeline::ScanReport;

/// Default maximum number of cached scan verdicts held in memory.
pub const DEFAULT_CACHE_CAPACITY: usize = 4096;

/// Filesystem metadata fingerprint identifying a specific immutable revision of a file.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub struct FileFingerprint {
    /// File length in bytes.
    pub size_bytes: u64,
    /// Last modification timestamp seconds since Unix epoch (or `0` if unavailable).
    pub modified_secs: u64,
    /// Sub-second nanoseconds of last modification timestamp.
    pub modified_nanos: u32,
    /// Filesystem device identifier (`st_dev` on Unix, `0` elsewhere).
    pub device: u64,
    /// Filesystem inode number (`st_ino` on Unix, `0` elsewhere).
    pub inode: u64,
}

impl FileFingerprint {
    /// Extracts a [`FileFingerprint`] from [`std::fs::Metadata`].
    ///
    /// Complexity: $O(1)$ time and space.
    pub fn from_metadata(meta: &Metadata) -> Self {
        let (modified_secs, modified_nanos) = meta
            .modified()
            .ok()
            .and_then(|t| t.duration_since(UNIX_EPOCH).ok())
            .map(|d| (d.as_secs(), d.subsec_nanos()))
            .unwrap_or((0, 0));

        let (device, inode) = platform_dev_ino(meta);

        Self {
            size_bytes: meta.len(),
            modified_secs,
            modified_nanos,
            device,
            inode,
        }
    }
}

#[cfg(unix)]
fn platform_dev_ino(meta: &Metadata) -> (u64, u64) {
    use std::os::unix::fs::MetadataExt;
    (meta.dev(), meta.ino())
}

#[cfg(not(unix))]
fn platform_dev_ino(_meta: &Metadata) -> (u64, u64) {
    (0, 0)
}

/// Runtime observability counters for [`VerdictCache`].
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct CacheStats {
    /// Current number of cached file verdicts.
    pub entries: usize,
    /// Configured maximum entry capacity.
    pub capacity: usize,
    /// Cumulative cache hits.
    pub hits: u64,
    /// Cumulative cache misses.
    pub misses: u64,
    /// Cumulative LRU evictions triggered by capacity bounds.
    pub evictions: u64,
    /// Current rule generation epoch (incremented on every full invalidation).
    pub generation: u64,
}

#[derive(Debug, Clone, PartialEq, Eq, Hash)]
struct CacheKey {
    path: PathBuf,
    fingerprint: FileFingerprint,
    generation: u64,
}

struct CacheEntry {
    last_access_tick: u64,
    report: ScanReport,
}

struct CacheInner {
    capacity: usize,
    generation: u64,
    tick: u64,
    hits: u64,
    misses: u64,
    evictions: u64,
    entries: HashMap<CacheKey, CacheEntry>,
    lru_order: BTreeMap<u64, CacheKey>,
}

/// Thread-safe bounded LRU cache storing [`ScanReport`]s keyed by path, filesystem
/// fingerprint (`size`, `mtime`, `dev`, `inode`), and rule generation.
///
/// Lookup, insertion, and LRU eviction all run in $O(\log C)$ time where $C$ is capacity.
pub struct VerdictCache {
    inner: Mutex<CacheInner>,
}

impl std::fmt::Debug for VerdictCache {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("VerdictCache")
            .field("stats", &self.stats())
            .finish()
    }
}

impl VerdictCache {
    /// Creates a new [`VerdictCache`] bounded to `capacity` entries (clamped to at least `1`).
    ///
    /// Complexity: $O(1)$ time and space.
    pub fn new(capacity: usize) -> Self {
        let cap = capacity.max(1);
        Self {
            inner: Mutex::new(CacheInner {
                capacity: cap,
                generation: 1,
                tick: 0,
                hits: 0,
                misses: 0,
                evictions: 0,
                entries: HashMap::with_capacity(cap.min(1024)),
                lru_order: BTreeMap::new(),
            }),
        }
    }

    /// Looks up a cached [`ScanReport`] for `(path, fingerprint)` in the active rule generation.
    ///
    /// Updates recency ordering on hit. Returns `None` on miss or if the mutex is poisoned.
    ///
    /// Complexity: $O(\log C)$ time and $O(1)$ auxiliary space.
    pub fn get(&self, path: &Path, fingerprint: FileFingerprint) -> Option<ScanReport> {
        let mut inner = self.inner.lock().ok()?;
        let key = CacheKey {
            path: path.to_path_buf(),
            fingerprint,
            generation: inner.generation,
        };

        let old_tick = match inner.entries.get(&key) {
            Some(entry) => entry.last_access_tick,
            None => {
                inner.misses = inner.misses.saturating_add(1);
                return None;
            }
        };

        inner.lru_order.remove(&old_tick);
        inner.tick = inner.tick.saturating_add(1);
        let next_tick = inner.tick;
        inner.hits = inner.hits.saturating_add(1);
        inner.lru_order.insert(next_tick, key.clone());

        let entry = inner.entries.get_mut(&key)?;
        entry.last_access_tick = next_tick;
        Some(entry.report.clone())
    }

    /// Inserts or refreshes a [`ScanReport`] for `(path, fingerprint)`, evicting the
    /// least-recently-used entry if the cache has reached its configured capacity.
    ///
    /// Complexity: $O(\log C)$ time and $O(1)$ amortized space.
    pub fn insert(&self, path: PathBuf, fingerprint: FileFingerprint, report: ScanReport) {
        let Ok(mut inner) = self.inner.lock() else {
            return;
        };

        let key = CacheKey {
            path,
            fingerprint,
            generation: inner.generation,
        };

        if let Some(existing) = inner.entries.remove(&key) {
            inner.lru_order.remove(&existing.last_access_tick);
        }

        while inner.entries.len() >= inner.capacity {
            if let Some((_, oldest_key)) = inner.lru_order.pop_first() {
                inner.entries.remove(&oldest_key);
                inner.evictions = inner.evictions.saturating_add(1);
            } else {
                break;
            }
        }

        inner.tick = inner.tick.saturating_add(1);
        let next_tick = inner.tick;
        inner.lru_order.insert(next_tick, key.clone());
        inner.entries.insert(
            key,
            CacheEntry {
                last_access_tick: next_tick,
                report,
            },
        );
    }

    /// Advances the rule generation counter and clears all cached verdicts.
    ///
    /// Must be invoked whenever compiled YARA-X rules or hash reputation policies change.
    ///
    /// Complexity: $O(N)$ deallocation time where $N \le C$.
    pub fn invalidate_all(&self) -> u64 {
        let Ok(mut inner) = self.inner.lock() else {
            return 0;
        };
        inner.generation = inner.generation.saturating_add(1);
        inner.entries.clear();
        inner.lru_order.clear();
        inner.generation
    }

    /// Returns a point-in-time snapshot of [`CacheStats`].
    ///
    /// Complexity: $O(1)$ time and space.
    pub fn stats(&self) -> CacheStats {
        let Ok(inner) = self.inner.lock() else {
            return CacheStats::default();
        };
        CacheStats {
            entries: inner.entries.len(),
            capacity: inner.capacity,
            hits: inner.hits,
            misses: inner.misses,
            evictions: inner.evictions,
            generation: inner.generation,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::hashing::FileMetrics;
    use crate::pipeline::Verdict;

    fn sample_report(target: &str) -> ScanReport {
        ScanReport {
            schema_version: crate::pipeline::REPORT_SCHEMA_VERSION,
            target: target.to_string(),
            verdict: Verdict::Clean,
            score: 0,
            metrics: FileMetrics {
                size_bytes: 16,
                sha256: "0".repeat(64),
                blake3: "1".repeat(64),
                shannon_entropy: 1.0,
            },
            yara_matches: Vec::new(),
            binary_report: None,
            indicators: Vec::new(),
            scanned_archive_entries: 0,
            duration_ms: 1,
        }
    }

    fn fp(size: u64, mtime: u64, ino: u64) -> FileFingerprint {
        FileFingerprint {
            size_bytes: size,
            modified_secs: mtime,
            modified_nanos: 0,
            device: 1,
            inode: ino,
        }
    }

    #[test]
    fn lru_eviction_and_generation_invalidation_work() {
        let cache = VerdictCache::new(2);
        let p1 = PathBuf::from("/tmp/a");
        let p2 = PathBuf::from("/tmp/b");
        let p3 = PathBuf::from("/tmp/c");

        cache.insert(p1.clone(), fp(10, 100, 1), sample_report("/tmp/a"));
        cache.insert(p2.clone(), fp(20, 100, 2), sample_report("/tmp/b"));

        // Touch p1 so p2 becomes least-recently-used.
        assert!(cache.get(&p1, fp(10, 100, 1)).is_some());

        // Inserting p3 must evict p2, keeping p1 and p3.
        cache.insert(p3.clone(), fp(30, 100, 3), sample_report("/tmp/c"));
        assert!(cache.get(&p2, fp(20, 100, 2)).is_none());
        assert!(cache.get(&p1, fp(10, 100, 1)).is_some());
        assert!(cache.get(&p3, fp(30, 100, 3)).is_some());

        // Modified mtime/size on p1 must miss automatically.
        assert!(cache.get(&p1, fp(11, 101, 1)).is_none());

        let stats = cache.stats();
        assert_eq!(stats.evictions, 1);
        assert_eq!(stats.hits, 3);

        // Rule reload invalidation wipes cache and increments generation.
        let new_gen = cache.invalidate_all();
        assert_eq!(new_gen, 2);
        assert!(cache.get(&p1, fp(10, 100, 1)).is_none());
        assert_eq!(cache.stats().entries, 0);
    }
}
