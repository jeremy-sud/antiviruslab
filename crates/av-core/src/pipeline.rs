//! Layered Defense-in-Depth scanning pipeline and parallel directory scanner.
//!
//! Pipeline layers:
//! 1. **Layer 1 (Fast Hash Reputation):** Single-pass `SHA-256` / `BLAKE3` + Shannon entropy
//!    followed by allowlist/blocklist lookup.
//! 2. **Layer 2 (YARA-X Signatures):** Compiled in-memory YARA-X rules evaluation.
//! 3. **Layer 3 (Binary Structural Inspection):** Zero-trust `ELF`/`PE` analysis via `goblin`
//!    (`W+X` sections/segments, executable stack, code entropy `> 7.4`, packer names, imports)
//!    plus bounded recursive archive inspection (up to depth `3`).
//! 4. **Layer 4 (Heuristic Score & Verdict):** Weighted aggregation into [`Verdict::Clean`],
//!    [`Verdict::Suspicious`], or [`Verdict::Malicious`].

use std::fs::File;
use std::io::Read;
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::time::Instant;

use rayon::prelude::*;
use serde::{Deserialize, Serialize};
use tracing::{debug, warn};
use walkdir::WalkDir;

use crate::archive::{ArchiveLimits, detect_archive_kind, extract_recursive};
use crate::binary::{BinaryReport, inspect_binary};
use crate::cache::{FileFingerprint, VerdictCache};
use crate::error::{EngineError, EngineResult};
use crate::hashing::{FileMetrics, SinglePassAnalyzer};
use crate::reputation::{HashReputation, HashReputationLookup, NoopHashStore};
use crate::scripts::inspect_script;
use crate::signature::{NoopTrustedSigners, TrustedSignerLookup};
use crate::yara::{YaraEngine, YaraMatch};

/// Stable JSON schema version for [`ScanReport`] and [`DirectoryScanSummary`].
pub const REPORT_SCHEMA_VERSION: u32 = 1;

const fn default_report_schema_version() -> u32 {
    REPORT_SCHEMA_VERSION
}

/// Default maximum single file size loaded for deep analysis (100 MiB).
pub const DEFAULT_MAX_FILE_SIZE: u64 = 100 * 1024 * 1024;

/// Default minimum heuristic score required to classify an artifact as [`Verdict::Suspicious`].
pub const DEFAULT_SUSPICIOUS_THRESHOLD: u32 = 30;

/// Default minimum heuristic score required to classify an artifact as [`Verdict::Malicious`].
pub const DEFAULT_MALICIOUS_THRESHOLD: u32 = 70;

/// Default whole-file Shannon entropy threshold for non-archive payloads (`>= 1024` bytes).
pub const DEFAULT_HIGH_FILE_ENTROPY_THRESHOLD: f64 = 7.8;

/// Final threat verdict emitted by Layer 4 heuristic scoring.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum Verdict {
    /// No malicious or suspicious indicators reached threshold (or artifact is allowlisted).
    Clean,
    /// Indicators warrant analyst review or heightened monitoring.
    Suspicious,
    /// High-confidence threat match or combined structural/signature risk.
    Malicious,
}

impl std::fmt::Display for Verdict {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Clean => f.write_str("clean"),
            Self::Suspicious => f.write_str("suspicious"),
            Self::Malicious => f.write_str("malicious"),
        }
    }
}

/// Detection layer that produced a given [`Indicator`].
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum IndicatorSource {
    /// Layer 1 hash allowlist/blocklist lookup.
    HashReputation,
    /// Layer 2 YARA-X signature match.
    YaraSignature,
    /// Layer 3 `goblin` ELF/PE/Mach-O structural anomaly.
    BinaryStructure,
    /// Layer 3 script obfuscation or download-execute heuristic.
    ScriptHeuristic,
    /// Statistical entropy heuristic.
    HeuristicEntropy,
    /// Recursive archive anti-DoS or structural anomaly.
    ArchiveSecurity,
}

/// A single weighted risk signal contributing to the final heuristic score.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Indicator {
    /// Detection layer that emitted this indicator.
    pub source: IndicatorSource,
    /// Machine-readable indicator identifier (e.g., `YARA_MATCH`, `ELF_WX_SECTION`).
    pub code: String,
    /// Human-readable explanation of the finding.
    pub description: String,
    /// Weighted risk points contributed to the Layer 4 score.
    pub weight: u32,
    /// Optional nested location context (e.g., archive virtual path).
    pub context: Option<String>,
}

/// Configuration knobs governing resource caps and heuristic scoring thresholds.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ScanConfig {
    /// Maximum single file size in bytes read into memory for full multi-layer scanning.
    pub max_file_size: u64,
    /// Anti-DoS limits applied to nested archives (`ZIP`, `TAR`, `TAR.GZ`).
    pub archive_limits: ArchiveLimits,
    /// Inclusive score threshold for [`Verdict::Suspicious`].
    pub suspicious_threshold: u32,
    /// Inclusive score threshold for [`Verdict::Malicious`].
    pub malicious_threshold: u32,
    /// Whole-file Shannon entropy threshold applied to non-archive payloads >= 1024 bytes.
    pub high_file_entropy_threshold: f64,
}

impl Default for ScanConfig {
    fn default() -> Self {
        Self {
            max_file_size: DEFAULT_MAX_FILE_SIZE,
            archive_limits: ArchiveLimits::default(),
            suspicious_threshold: DEFAULT_SUSPICIOUS_THRESHOLD,
            malicious_threshold: DEFAULT_MALICIOUS_THRESHOLD,
            high_file_entropy_threshold: DEFAULT_HIGH_FILE_ENTROPY_THRESHOLD,
        }
    }
}

impl ScanConfig {
    /// Validates threshold ordering and nested archive limits.
    ///
    /// Complexity: $O(1)$ time and space.
    pub fn validate(&self) -> EngineResult<()> {
        if self.max_file_size == 0 {
            return Err(EngineError::InvalidConfiguration(
                "max_file_size must be greater than zero".to_string(),
            ));
        }
        if self.suspicious_threshold == 0 || self.suspicious_threshold > self.malicious_threshold {
            return Err(EngineError::InvalidConfiguration(
                "thresholds must satisfy 0 < suspicious_threshold <= malicious_threshold"
                    .to_string(),
            ));
        }
        self.archive_limits.validated()?;
        Ok(())
    }
}

/// Complete layered analysis report for a single scanned file or memory buffer.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct ScanReport {
    /// JSON schema version (`1` for all `1.x` LTS releases).
    #[serde(default = "default_report_schema_version")]
    pub schema_version: u32,
    /// Target identifier (filesystem path or virtual label).
    pub target: String,
    /// Final Layer 4 verdict.
    pub verdict: Verdict,
    /// Aggregated heuristic score clamped to `[0, 100]`.
    pub score: u32,
    /// Single-pass cryptographic digests, file size, and Shannon entropy.
    pub metrics: FileMetrics,
    /// All YARA-X matches triggered on the artifact or its extracted archive entries.
    pub yara_matches: Vec<YaraMatch>,
    /// Binary structural report if the top-level target is an ELF/PE or malformed executable.
    pub binary_report: Option<BinaryReport>,
    /// Full list of weighted indicators explaining how `score` and `verdict` were derived.
    pub indicators: Vec<Indicator>,
    /// Number of nested archive entries extracted and scanned.
    pub scanned_archive_entries: usize,
    /// Wall-clock scan duration in milliseconds.
    pub duration_ms: u64,
}

impl ScanReport {
    /// Returns a concise primary threat label derived from the highest-priority indicator,
    /// suitable for quarantine catalogs and telemetry alerts.
    ///
    /// Complexity: $O(|indicators|)$ time and $O(|label|)$ space.
    pub fn primary_threat_name(&self) -> String {
        if let Some(yara) = self.yara_matches.first() {
            return format!("YARA.{}", yara.rule_name);
        }
        if let Some(top) = self.indicators.iter().max_by_key(|ind| ind.weight) {
            return top.code.clone();
        }
        self.verdict.to_string()
    }
}

/// Per-file failure encountered during a recursive directory scan.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ScanFileError {
    /// Path that failed to scan.
    pub path: PathBuf,
    /// Error message explaining the failure.
    pub error: String,
}

/// Aggregated result of scanning an entire directory tree in parallel using `rayon`.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct DirectoryScanSummary {
    /// JSON schema version (`1` for all `1.x` LTS releases).
    #[serde(default = "default_report_schema_version")]
    pub schema_version: u32,
    /// Root path that was scanned.
    pub root: PathBuf,
    /// Total files successfully scanned.
    pub files_scanned: usize,
    /// Number of files classified as [`Verdict::Clean`].
    pub clean_count: usize,
    /// Number of files classified as [`Verdict::Suspicious`].
    pub suspicious_count: usize,
    /// Number of files classified as [`Verdict::Malicious`].
    pub malicious_count: usize,
    /// Number of files that failed to open or violated file-size caps.
    pub error_count: usize,
    /// Individual scan reports sorted deterministically by target path.
    pub reports: Vec<ScanReport>,
    /// Non-fatal per-file errors encountered during traversal or reading.
    pub errors: Vec<ScanFileError>,
    /// Total wall-clock duration of the directory scan in milliseconds.
    pub duration_ms: u64,
}

/// Stateless, thread-safe 4-layer antivirus scanning engine.
///
/// Cloning [`ScanEngine`] is inexpensive ($O(1)$) and safe to share across `rayon` or `tokio` tasks.
#[derive(Clone)]
pub struct ScanEngine {
    yara: YaraEngine,
    reputation: Arc<dyn HashReputationLookup>,
    trusted_signers: Arc<dyn TrustedSignerLookup>,
    cache: Option<Arc<VerdictCache>>,
    config: ScanConfig,
}

impl ScanEngine {
    /// Constructs a new [`ScanEngine`] with the provided compiled [`YaraEngine`] and [`ScanConfig`].
    ///
    /// Returns [`EngineError::InvalidConfiguration`] if `config` violates safety invariants.
    ///
    /// Complexity: $O(1)$ time and space.
    pub fn new(yara: YaraEngine, config: ScanConfig) -> EngineResult<Self> {
        config.validate()?;
        Ok(Self {
            yara,
            reputation: Arc::new(NoopHashStore),
            trusted_signers: Arc::new(NoopTrustedSigners),
            cache: None,
            config,
        })
    }

    /// Attaches a custom Layer 1 [`HashReputationLookup`] backend (such as SQLite WAL or in-memory store).
    ///
    /// Complexity: $O(1)$ time and space.
    pub fn with_reputation(mut self, reputation: Arc<dyn HashReputationLookup>) -> Self {
        self.reputation = reputation;
        self
    }

    /// Attaches a [`TrustedSignerLookup`] provider used to recognize trusted Authenticode
    /// X.509 certificate `SHA-256` thumbprints and dampen heuristic false positives on
    /// legitimately signed software.
    ///
    /// Complexity: $O(1)$ time and space.
    pub fn with_trusted_signers(mut self, trusted_signers: Arc<dyn TrustedSignerLookup>) -> Self {
        self.trusted_signers = trusted_signers;
        self
    }

    /// Attaches a bounded LRU [`VerdictCache`] keyed by filesystem fingerprint (`mtime`, `size`, `inode`).
    ///
    /// Complexity: $O(1)$ time and space.
    pub fn with_verdict_cache(mut self, cache: Arc<VerdictCache>) -> Self {
        self.cache = Some(cache);
        self
    }

    /// Returns a reference to the attached [`VerdictCache`], if configured.
    ///
    /// Complexity: $O(1)$ time and space.
    pub fn verdict_cache(&self) -> Option<&Arc<VerdictCache>> {
        self.cache.as_ref()
    }

    /// Returns a reference to the engine's active [`ScanConfig`].
    ///
    /// Complexity: $O(1)$ time and space.
    pub const fn config(&self) -> &ScanConfig {
        &self.config
    }

    /// Returns the number of compiled YARA-X rules loaded into this engine.
    ///
    /// Complexity: $O(1)$ time and space.
    pub fn yara_rule_count(&self) -> usize {
        self.yara.rule_count()
    }

    /// Executes the full 4-layer defense-in-depth pipeline against an in-memory byte slice.
    ///
    /// Complexity: $O(|data| + U)$ where $U$ is bounded recursive archive extraction bytes.
    pub fn scan_bytes(&self, target: &str, data: &[u8]) -> EngineResult<ScanReport> {
        let start = Instant::now();

        if (data.len() as u64) > self.config.max_file_size {
            return Err(EngineError::ResourceLimitExceeded {
                resource: "max_file_size".to_string(),
                limit: self.config.max_file_size,
                actual: data.len() as u64,
            });
        }

        // Layer 1: Single-pass SHA-256 + BLAKE3 + Shannon entropy + Reputation lookup.
        let metrics = SinglePassAnalyzer::analyze_bytes(data);
        let reputation = self.reputation.lookup(&metrics.sha256, &metrics.blake3)?;

        if let HashReputation::Allowlisted { reason } = reputation {
            debug!(target = %target, sha256 = %metrics.sha256, ?reason, "Layer 1 allowlist hit");
            return Ok(ScanReport {
                schema_version: REPORT_SCHEMA_VERSION,
                target: target.to_string(),
                verdict: Verdict::Clean,
                score: 0,
                metrics,
                yara_matches: Vec::new(),
                binary_report: None,
                indicators: Vec::new(),
                scanned_archive_entries: 0,
                duration_ms: start.elapsed().as_millis() as u64,
            });
        }

        let mut indicators = Vec::new();
        let mut yara_matches = Vec::new();

        if let HashReputation::Blocklisted { threat_name } = reputation {
            indicators.push(Indicator {
                source: IndicatorSource::HashReputation,
                code: "HASH_BLOCKLISTED".to_string(),
                description: format!("matched known-malicious hash reputation: {threat_name}"),
                weight: 100,
                context: None,
            });
        }

        let is_archive = detect_archive_kind(data).is_some();

        // Layer 2 & Layer 3 on top-level artifact.
        let top_binary = self.evaluate_payload(
            data,
            &metrics,
            is_archive,
            None,
            &mut yara_matches,
            &mut indicators,
        )?;

        // Bounded recursive archive inspection (up to depth 3).
        let mut scanned_archive_entries = 0usize;
        if is_archive {
            let extraction = extract_recursive(target, data, &self.config.archive_limits)?;
            if extraction.limit_triggered {
                indicators.push(Indicator {
                    source: IndicatorSource::ArchiveSecurity,
                    code: "ARCHIVE_RESOURCE_LIMIT".to_string(),
                    description: extraction
                        .warnings
                        .first()
                        .cloned()
                        .unwrap_or_else(|| "archive exceeded anti-DoS safety ceiling".to_string()),
                    weight: 40,
                    context: Some(target.to_string()),
                });
            }

            for entry in &extraction.entries {
                scanned_archive_entries = scanned_archive_entries.saturating_add(1);
                let entry_metrics = SinglePassAnalyzer::analyze_bytes(&entry.data);
                let entry_rep = self
                    .reputation
                    .lookup(&entry_metrics.sha256, &entry_metrics.blake3)?;

                if let HashReputation::Allowlisted { .. } = entry_rep {
                    continue;
                }
                if let HashReputation::Blocklisted { threat_name } = entry_rep {
                    indicators.push(Indicator {
                        source: IndicatorSource::HashReputation,
                        code: "ARCHIVE_MEMBER_BLOCKLISTED".to_string(),
                        description: format!("archive member matched blocklist: {threat_name}"),
                        weight: 100,
                        context: Some(entry.virtual_path.clone()),
                    });
                }

                let entry_is_archive = detect_archive_kind(&entry.data).is_some();
                let _ = self.evaluate_payload(
                    &entry.data,
                    &entry_metrics,
                    entry_is_archive,
                    Some(entry.virtual_path.clone()),
                    &mut yara_matches,
                    &mut indicators,
                )?;
            }
        }

        // Layer 4: Weighted heuristic scoring and verdict assignment.
        let score = indicators
            .iter()
            .fold(0u32, |acc, ind| acc.saturating_add(ind.weight))
            .min(100);

        let verdict = if score >= self.config.malicious_threshold {
            Verdict::Malicious
        } else if score >= self.config.suspicious_threshold {
            Verdict::Suspicious
        } else {
            Verdict::Clean
        };

        Ok(ScanReport {
            schema_version: REPORT_SCHEMA_VERSION,
            target: target.to_string(),
            verdict,
            score,
            metrics,
            yara_matches,
            binary_report: top_binary,
            indicators,
            scanned_archive_entries,
            duration_ms: start.elapsed().as_millis() as u64,
        })
    }

    /// Reads a single file safely within `config.max_file_size` and runs the 4-layer pipeline.
    ///
    /// If a [`VerdictCache`] is attached and `(path, FileFingerprint)` hits, returns the
    /// cached [`ScanReport`] without re-reading file contents.
    ///
    /// Complexity: $O(\log C)$ on cache hit; $O(|file|)$ time and bounded memory on miss.
    pub fn scan_file(&self, path: &Path) -> EngineResult<ScanReport> {
        let metadata =
            std::fs::metadata(path).map_err(|err| EngineError::io_with_path(path, err))?;
        let file_len = metadata.len();
        if file_len > self.config.max_file_size {
            return Err(EngineError::ResourceLimitExceeded {
                resource: "max_file_size".to_string(),
                limit: self.config.max_file_size,
                actual: file_len,
            });
        }

        let fingerprint = FileFingerprint::from_metadata(&metadata);
        if let Some(ref cache) = self.cache
            && let Some(cached) = cache.get(path, fingerprint)
        {
            debug!(target = %path.display(), "verdict cache hit");
            return Ok(cached);
        }

        let file = File::open(path).map_err(|err| EngineError::io_with_path(path, err))?;
        let cap = usize::try_from(file_len).unwrap_or(0);
        let mut buffer = Vec::with_capacity(cap);
        let probe_limit = self.config.max_file_size.saturating_add(1);
        file.take(probe_limit)
            .read_to_end(&mut buffer)
            .map_err(|err| EngineError::io_with_path(path, err))?;

        if (buffer.len() as u64) > self.config.max_file_size {
            return Err(EngineError::ResourceLimitExceeded {
                resource: "max_file_size".to_string(),
                limit: self.config.max_file_size,
                actual: buffer.len() as u64,
            });
        }

        let target_label = path.display().to_string();
        let report = self.scan_bytes(&target_label, &buffer)?;
        if let Some(ref cache) = self.cache {
            cache.insert(path.to_path_buf(), fingerprint, report.clone());
        }
        Ok(report)
    }

    /// Recursively discovers all regular files beneath `path` and scans them in parallel using `rayon`.
    ///
    /// If `path` is a single regular file, scans that file and returns a 1-file summary.
    /// Individual file I/O or size-limit errors are recorded in [`DirectoryScanSummary::errors`]
    /// without aborting the remaining batch.
    ///
    /// Complexity: $O(\frac{1}{P} \sum |file_i| + N \log N)$ wall-clock time across $P$ worker threads.
    pub fn scan_directory(&self, path: &Path) -> EngineResult<DirectoryScanSummary> {
        let start = Instant::now();
        if !path.exists() {
            return Err(EngineError::io_with_path(
                path,
                std::io::Error::new(std::io::ErrorKind::NotFound, "scan target does not exist"),
            ));
        }

        let mut files = Vec::new();
        let mut errors = Vec::new();

        if path.is_file() {
            files.push(path.to_path_buf());
        } else {
            for entry_res in WalkDir::new(path).follow_links(false) {
                match entry_res {
                    Ok(entry) => {
                        if entry.file_type().is_file() {
                            files.push(entry.into_path());
                        }
                    }
                    Err(err) => {
                        let failed_path = err
                            .path()
                            .map(Path::to_path_buf)
                            .unwrap_or_else(|| path.to_path_buf());
                        warn!(path = %failed_path.display(), error = %err, "failed traversing path");
                        errors.push(ScanFileError {
                            path: failed_path,
                            error: err.to_string(),
                        });
                    }
                }
            }
        }

        let outcomes: Vec<Result<ScanReport, ScanFileError>> = files
            .par_iter()
            .map(|file_path| {
                self.scan_file(file_path).map_err(|err| ScanFileError {
                    path: file_path.clone(),
                    error: err.to_string(),
                })
            })
            .collect();

        let mut reports = Vec::with_capacity(outcomes.len());
        let mut clean_count = 0usize;
        let mut suspicious_count = 0usize;
        let mut malicious_count = 0usize;

        for outcome in outcomes {
            match outcome {
                Ok(report) => {
                    match report.verdict {
                        Verdict::Clean => clean_count += 1,
                        Verdict::Suspicious => suspicious_count += 1,
                        Verdict::Malicious => malicious_count += 1,
                    }
                    reports.push(report);
                }
                Err(file_err) => errors.push(file_err),
            }
        }

        reports.sort_by(|a, b| a.target.cmp(&b.target));
        errors.sort_by(|a, b| a.path.cmp(&b.path));

        Ok(DirectoryScanSummary {
            schema_version: REPORT_SCHEMA_VERSION,
            root: path.to_path_buf(),
            files_scanned: reports.len(),
            clean_count,
            suspicious_count,
            malicious_count,
            error_count: errors.len(),
            reports,
            errors,
            duration_ms: start.elapsed().as_millis() as u64,
        })
    }

    /// Runs Layer 2 (YARA-X), Layer 3 (ELF/PE structural inspection), and whole-file entropy heuristic.
    fn evaluate_payload(
        &self,
        data: &[u8],
        metrics: &FileMetrics,
        is_archive: bool,
        context: Option<String>,
        yara_matches_out: &mut Vec<YaraMatch>,
        indicators_out: &mut Vec<Indicator>,
    ) -> EngineResult<Option<BinaryReport>> {
        // Layer 2: YARA-X signature evaluation.
        let matches = self.yara.scan_bytes(data)?;
        for matched in matches {
            let weight = matched.severity.default_weight();
            indicators_out.push(Indicator {
                source: IndicatorSource::YaraSignature,
                code: format!("YARA_{}", matched.rule_name),
                description: matched
                    .description
                    .clone()
                    .unwrap_or_else(|| format!("matched YARA rule '{}'", matched.rule_name)),
                weight,
                context: context.clone(),
            });
            yara_matches_out.push(matched);
        }

        // Layer 3: Structural binary inspection via goblin (ELF, PE, Mach-O + Authenticode).
        let mut binary_report = inspect_binary(data);
        let relevant_binary = binary_report.is_relevant();
        if relevant_binary {
            let mut is_trusted_publisher = false;
            if let Some(ref mut sig) = binary_report.digital_signature
                && sig.structure_valid
            {
                for cert in &sig.certificates {
                    if self
                        .trusted_signers
                        .is_trusted_thumbprint(&cert.sha256_thumbprint)?
                    {
                        sig.trusted_publisher = true;
                        is_trusted_publisher = true;
                        break;
                    }
                }
            }

            // Dampen purely heuristic structural weights by 50% when validly signed by an
            // explicitly trusted publisher (never overrides deterministic Layer 1 or YARA hits).
            for anomaly in &binary_report.anomalies {
                let effective_weight = if is_trusted_publisher {
                    anomaly.severity_weight / 2
                } else {
                    anomaly.severity_weight
                };
                if effective_weight > 0 {
                    indicators_out.push(Indicator {
                        source: IndicatorSource::BinaryStructure,
                        code: format!("{:?}", anomaly.kind).to_uppercase(),
                        description: anomaly.detail.clone(),
                        weight: effective_weight,
                        context: context.clone(),
                    });
                }
            }
        } else if !is_archive {
            // Layer 3b: Obfuscated script heuristic analysis + YARA re-scan on decoded payloads.
            let script_report = inspect_script(data);
            for ind in &script_report.indicators {
                indicators_out.push(Indicator {
                    source: IndicatorSource::ScriptHeuristic,
                    code: format!("{:?}", ind.kind).to_uppercase(),
                    description: ind.detail.clone(),
                    weight: ind.weight,
                    context: context.clone(),
                });
            }

            for (idx, decoded) in script_report.decoded_payloads.iter().enumerate() {
                let decoded_matches = self.yara.scan_bytes(decoded)?;
                let decoded_ctx = match &context {
                    Some(parent) => Some(format!("{parent}!<decoded_script_{idx}>")),
                    None => Some(format!("<decoded_script_{idx}>")),
                };
                for matched in decoded_matches {
                    let weight = matched.severity.default_weight();
                    indicators_out.push(Indicator {
                        source: IndicatorSource::YaraSignature,
                        code: format!("YARA_{}", matched.rule_name),
                        description: matched.description.clone().unwrap_or_else(|| {
                            format!(
                                "matched YARA rule '{}' inside decoded script payload",
                                matched.rule_name
                            )
                        }),
                        weight,
                        context: decoded_ctx.clone(),
                    });
                    yara_matches_out.push(matched);
                }
            }

            if !script_report.is_relevant()
                && metrics.size_bytes >= 1024
                && metrics.shannon_entropy > self.config.high_file_entropy_threshold
            {
                // Non-binary, non-archive high-entropy blob (e.g., encrypted shellcode/dropper payload).
                indicators_out.push(Indicator {
                    source: IndicatorSource::HeuristicEntropy,
                    code: "HIGH_ENTROPY_PAYLOAD".to_string(),
                    description: format!(
                        "payload Shannon entropy ({:.2}) exceeds threshold ({:.2})",
                        metrics.shannon_entropy, self.config.high_file_entropy_threshold
                    ),
                    weight: 30,
                    context,
                });
            }
        }

        Ok(relevant_binary.then_some(binary_report))
    }
}

#[cfg(test)]
mod tests {
    use std::io::{Cursor, Write};

    use super::*;
    use crate::reputation::InMemoryHashStore;

    const EICAR_RULE: &str = r#"
        rule EICAR_Standard_Test_File {
            meta:
                description = "Standard EICAR Anti-Malware Test File"
                family = "test"
                severity = "critical"
            strings:
                $eicar = "X5O!P%@AP[4\\PZX54(P^)7CC)7}$EICAR-STANDARD-ANTIVIRUS-TEST-FILE!$H+H*"
            condition:
                $eicar
        }
    "#;

    const EICAR_BYTES: &[u8] =
        b"X5O!P%@AP[4\\PZX54(P^)7CC)7}$EICAR-STANDARD-ANTIVIRUS-TEST-FILE!$H+H*";

    #[test]
    fn pipeline_detects_eicar_as_malicious_and_allows_allowlist_override() -> EngineResult<()> {
        let yara = YaraEngine::from_source(EICAR_RULE)?;
        let engine = ScanEngine::new(yara.clone(), ScanConfig::default())?;

        let report = engine.scan_bytes("eicar.com", EICAR_BYTES)?;
        assert_eq!(report.verdict, Verdict::Malicious);
        assert_eq!(report.score, 100);
        assert_eq!(report.yara_matches.len(), 1);
        assert_eq!(
            report.primary_threat_name(),
            "YARA.EICAR_Standard_Test_File"
        );

        let serialized = serde_json::to_string(&report)
            .map_err(|err| EngineError::InvalidConfiguration(err.to_string()))?;
        assert!(serialized.contains("EICAR_Standard_Test_File"));

        // Layer 1 allowlist override short-circuits cleanly.
        let mut store = InMemoryHashStore::new();
        store.allow_hash(&report.metrics.sha256, Some("explicit test waiver".into()));
        let engine_with_allow =
            ScanEngine::new(yara, ScanConfig::default())?.with_reputation(Arc::new(store));
        let waived = engine_with_allow.scan_bytes("eicar.com", EICAR_BYTES)?;
        assert_eq!(waived.verdict, Verdict::Clean);
        assert_eq!(waived.score, 0);
        Ok(())
    }

    #[test]
    fn pipeline_flags_high_entropy_blob_as_suspicious() -> EngineResult<()> {
        let engine = ScanEngine::new(YaraEngine::empty(), ScanConfig::default())?;
        let mut high_entropy = Vec::with_capacity(4096);
        for _ in 0..16 {
            for b in 0u8..=255u8 {
                high_entropy.push(b);
            }
        }
        let report = engine.scan_bytes("encrypted.blob", &high_entropy)?;
        assert_eq!(report.verdict, Verdict::Suspicious);
        assert!(report.metrics.shannon_entropy > 7.99);
        assert!(
            report
                .indicators
                .iter()
                .any(|i| i.code == "HIGH_ENTROPY_PAYLOAD")
        );
        Ok(())
    }

    #[test]
    fn pipeline_detects_eicar_inside_nested_zip() -> Result<(), Box<dyn std::error::Error>> {
        let mut inner = Cursor::new(Vec::new());
        {
            let mut w = zip::ZipWriter::new(&mut inner);
            w.start_file("eicar.txt", zip::write::SimpleFileOptions::default())?;
            w.write_all(EICAR_BYTES)?;
            w.finish()?;
        }
        let mut outer = Cursor::new(Vec::new());
        {
            let mut w = zip::ZipWriter::new(&mut outer);
            w.start_file("inner.zip", zip::write::SimpleFileOptions::default())?;
            w.write_all(&inner.into_inner())?;
            w.finish()?;
        }

        let engine = ScanEngine::new(YaraEngine::from_source(EICAR_RULE)?, ScanConfig::default())?;
        let report = engine.scan_bytes("outer.zip", &outer.into_inner())?;
        assert_eq!(report.verdict, Verdict::Malicious);
        assert!(report.scanned_archive_entries >= 2);
        assert_eq!(report.yara_matches.len(), 1);
        Ok(())
    }

    #[test]
    fn parallel_directory_scan_summarizes_mixed_files() -> Result<(), Box<dyn std::error::Error>> {
        let tmp = tempfile::tempdir()?;
        std::fs::write(tmp.path().join("clean.txt"), b"hello benign world")?;
        std::fs::write(tmp.path().join("eicar.com"), EICAR_BYTES)?;
        std::fs::write(tmp.path().join("corrupt.elf"), b"\x7fELF\x02truncated")?;

        let engine = ScanEngine::new(YaraEngine::from_source(EICAR_RULE)?, ScanConfig::default())?;
        let summary = engine.scan_directory(tmp.path())?;
        assert_eq!(summary.files_scanned, 3);
        assert_eq!(summary.clean_count, 1);
        assert_eq!(summary.suspicious_count, 1);
        assert_eq!(summary.malicious_count, 1);
        assert_eq!(summary.error_count, 0);
        Ok(())
    }

    #[test]
    fn pipeline_catches_yara_inside_utf16le_obfuscated_powershell_script() -> EngineResult<()> {
        use base64::Engine as _;
        use base64::engine::general_purpose::STANDARD;

        let eicar_str = std::str::from_utf8(EICAR_BYTES)
            .map_err(|err| EngineError::InvalidConfiguration(err.to_string()))?;
        let utf16le: Vec<u8> = eicar_str
            .encode_utf16()
            .flat_map(|u| u.to_le_bytes())
            .collect();
        let script = format!(
            "powershell.exe -EncodedCommand {}",
            STANDARD.encode(utf16le)
        );

        let engine = ScanEngine::new(YaraEngine::from_source(EICAR_RULE)?, ScanConfig::default())?;
        let report = engine.scan_bytes("dropper.ps1", script.as_bytes())?;
        assert_eq!(report.verdict, Verdict::Malicious);
        assert_eq!(report.yara_matches.len(), 1);
        assert!(
            report
                .indicators
                .iter()
                .any(|i| i.source == IndicatorSource::ScriptHeuristic)
        );
        Ok(())
    }
}
