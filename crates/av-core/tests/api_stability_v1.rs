//! Public API & JSON Schema stability contract tests for `av-core` `1.x` LTS.
//!
//! Any accidental SemVer breaking change to stabilized types, method signatures,
//! or JSON schema defaults will fail this test immediately in CI.

use av_core::{
    ArchiveLimits, CORE_API_VERSION, CacheStats, DEFAULT_CACHE_CAPACITY, FEED_SCHEMA_VERSION,
    FileMetrics, HashReputation, InMemoryHashStore, InMemoryTrustedSigners, MAX_ARCHIVE_DEPTH,
    REPORT_SCHEMA_VERSION, ScanConfig, ScanEngine, ScanReport, SinglePassAnalyzer, Verdict,
    VerdictCache, YaraEngine,
};

#[test]
fn v1_public_api_constants_and_json_contract_are_stable() -> Result<(), Box<dyn std::error::Error>>
{
    assert!(!CORE_API_VERSION.is_empty());
    assert_eq!(REPORT_SCHEMA_VERSION, 1);
    assert_eq!(FEED_SCHEMA_VERSION, 1);
    assert_eq!(MAX_ARCHIVE_DEPTH, 3);
    assert_eq!(DEFAULT_CACHE_CAPACITY, 4096);

    let limits = ArchiveLimits::default();
    limits.validated()?;

    let cfg = ScanConfig::default();
    cfg.validate()?;

    let yara = YaraEngine::empty();
    let engine = ScanEngine::new(yara, cfg)?
        .with_reputation(std::sync::Arc::new(InMemoryHashStore::default()))
        .with_trusted_signers(std::sync::Arc::new(InMemoryTrustedSigners::default()))
        .with_verdict_cache(std::sync::Arc::new(VerdictCache::new(64)));

    let report = engine.scan_bytes("v1_contract.txt", b"Aegis EDR 1.0 LTS stable contract")?;
    assert_eq!(report.schema_version, REPORT_SCHEMA_VERSION);
    assert_eq!(report.verdict, Verdict::Clean);
    assert_eq!(report.score, 0);

    // JSON round-trip preserves schema_version and all fields.
    let serialized = serde_json::to_string(&report)?;
    let deserialized: ScanReport = serde_json::from_str(&serialized)?;
    assert_eq!(deserialized, report);

    // Backwards compatibility: a 0.x ScanReport JSON lacking `schema_version` deserializes cleanly.
    let legacy_json = serde_json::json!({
        "target": "legacy.bin",
        "verdict": "clean",
        "score": 0,
        "metrics": FileMetrics {
            size_bytes: 5,
            sha256: SinglePassAnalyzer::analyze_bytes(b"hello").sha256,
            blake3: SinglePassAnalyzer::analyze_bytes(b"hello").blake3,
            shannon_entropy: 1.92,
        },
        "yara_matches": [],
        "binary_report": null,
        "indicators": [],
        "scanned_archive_entries": 0,
        "duration_ms": 0
    });
    let upgraded: ScanReport = serde_json::from_value(legacy_json)?;
    assert_eq!(upgraded.schema_version, REPORT_SCHEMA_VERSION);

    let stats: CacheStats = VerdictCache::new(16).stats();
    assert_eq!(stats.capacity, 16);
    assert_eq!(HashReputation::Unknown, HashReputation::Unknown);
    Ok(())
}
