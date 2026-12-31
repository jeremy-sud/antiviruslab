//! Command definitions and execution handlers for `av-cli`.

use std::path::{Path, PathBuf};

use av_core::{DirectoryScanSummary, ScanConfig, ScanEngine, Verdict, YaraEngine};
use av_quarantine::{QuarantineManager, QuarantineRecord, RestoreResult};
use chrono::Utc;
use clap::{Args, Parser, Subcommand};
use serde::Serialize;
use tracing::{info, warn};

use crate::error::CliResult;

/// Process exit code when scan or command succeeds with zero malicious threats.
pub const EXIT_CLEAN: u8 = 0;

/// Process exit code when an operational, I/O, or argument error occurs.
pub const EXIT_ERROR: u8 = 1;

/// Process exit code when one or more malicious threats are detected during a scan.
pub const EXIT_THREAT_FOUND: u8 = 2;

/// Aegis EDR / Antivirus command-line interface.
#[derive(Debug, Parser)]
#[command(
    name = "av-cli",
    version,
    about = "Aegis EDR on-demand scanner, encrypted quarantine manager, and diagnostics"
)]
pub struct Cli {
    /// Emit machine-readable JSON output on stdout.
    #[arg(long, global = true, default_value_t = false)]
    pub json: bool,

    /// Path to the encrypted quarantine vault and SQLite WAL catalog directory.
    #[arg(
        long,
        global = true,
        env = "AEGIS_QUARANTINE_DIR",
        default_value = "quarantine"
    )]
    pub quarantine_dir: PathBuf,

    /// Subcommand to execute.
    #[command(subcommand)]
    pub command: Commands,
}

/// Top-level CLI subcommands.
#[derive(Debug, Subcommand)]
pub enum Commands {
    /// Scan a file or directory recursively using the 4-layer Aegis engine.
    Scan(ScanArgs),
    /// Manage isolated threats stored inside the encrypted quarantine vault.
    Quarantine(QuarantineArgs),
    /// Inspect engine health, loaded YARA-X rules, and SQLite WAL vault status.
    Diagnose(DiagnoseArgs),
}

/// Arguments for the `scan` subcommand.
#[derive(Debug, Args)]
pub struct ScanArgs {
    /// Target file or directory to scan.
    pub target: PathBuf,

    /// Directory containing `.yar`/`.yara` YARA-X signature files.
    #[arg(long, env = "AEGIS_RULES_DIR", default_value = "rules")]
    pub rules: PathBuf,

    /// Automatically encrypt and move malicious files into the quarantine vault.
    #[arg(long, default_value_t = false)]
    pub quarantine: bool,

    /// Maximum single file size in bytes eligible for full multi-layer inspection.
    #[arg(long, default_value_t = av_core::pipeline::DEFAULT_MAX_FILE_SIZE)]
    pub max_file_size: u64,
}

/// Arguments for the `quarantine` management command group.
#[derive(Debug, Args)]
pub struct QuarantineArgs {
    /// Quarantine action to perform.
    #[command(subcommand)]
    pub action: QuarantineAction,
}

/// Quarantine management subcommands.
#[derive(Debug, Subcommand)]
pub enum QuarantineAction {
    /// List quarantined samples recorded in the SQLite catalog.
    List {
        /// Include restored and deleted historical records in addition to active entries.
        #[arg(long, default_value_t = false)]
        all: bool,
    },
    /// Decrypt, verify integrity (`AEAD` + `SHA-256`), and restore a quarantined sample.
    Restore {
        /// Quarantine entry UUID to restore.
        id: String,
        /// Optional override destination path (defaults to original path).
        #[arg(long)]
        destination: Option<PathBuf>,
        /// Overwrite destination path if a file already exists there.
        #[arg(long, default_value_t = false)]
        force: bool,
    },
    /// Securely zero-overwrite and permanently remove a quarantined sample.
    Delete {
        /// Quarantine entry UUID to erase.
        id: String,
    },
}

/// Arguments for the `diagnose` subcommand.
#[derive(Debug, Args)]
pub struct DiagnoseArgs {
    /// Directory containing `.yar`/`.yara` YARA-X signature files to validate.
    #[arg(long, env = "AEGIS_RULES_DIR", default_value = "rules")]
    pub rules: PathBuf,
}

/// Quarantine action record included in `scan` output when `--quarantine` is enabled.
#[derive(Debug, Serialize)]
pub struct QuarantinedActionSummary {
    /// Assigned UUID in the SQLite quarantine catalog.
    pub quarantine_id: String,
    /// Original file path that was isolated.
    pub original_path: String,
    /// Threat label recorded with the entry.
    pub threat_name: String,
    /// SHA-256 digest of the isolated sample.
    pub sha256: String,
}

/// Structured output returned by `av-cli scan`.
#[derive(Debug, Serialize)]
pub struct ScanCommandOutput {
    /// RFC 3339 UTC timestamp when the scan finished.
    pub scanned_at: String,
    /// Number of YARA-X rules active during the scan.
    pub rules_loaded: usize,
    /// Parallel scan summary and per-file reports.
    pub summary: DirectoryScanSummary,
    /// Malicious files isolated during this scan (populated when `--quarantine` is set).
    pub quarantined: Vec<QuarantinedActionSummary>,
}

/// Structured output returned by `av-cli quarantine list`.
#[derive(Debug, Serialize)]
pub struct QuarantineListOutput {
    /// Vault directory inspected.
    pub vault_dir: PathBuf,
    /// Total entries returned.
    pub count: usize,
    /// Matching quarantine catalog entries.
    pub entries: Vec<QuarantineRecord>,
}

/// Structured output returned by `av-cli quarantine delete`.
#[derive(Debug, Serialize)]
pub struct QuarantineDeleteOutput {
    /// Deleted quarantine entry UUID.
    pub id: String,
    /// Resulting status string (`deleted`).
    pub status: String,
}

/// Structured output returned by `av-cli diagnose`.
#[derive(Debug, Serialize)]
pub struct DiagnoseOutput {
    /// Crate version string.
    pub version: String,
    /// Path checked for YARA-X rules.
    pub rules_dir: PathBuf,
    /// Whether the rules directory exists and compiled cleanly.
    pub rules_loaded: usize,
    /// Path of the quarantine vault.
    pub vault_dir: PathBuf,
    /// Active SQLite journal mode (expected `"wal"`).
    pub sqlite_journal_mode: String,
    /// Count of currently isolated quarantine samples.
    pub active_quarantine_entries: usize,
    /// Recent telemetry event count sampled from SQLite.
    pub recent_telemetry_count: usize,
}

/// Executes the `scan` subcommand and prints formatted human or JSON output.
///
/// Returns [`EXIT_THREAT_FOUND`] (`2`) when at least one file is classified as
/// [`Verdict::Malicious`], or [`EXIT_CLEAN`] (`0`) otherwise.
///
/// Complexity: $O(\frac{1}{P}\sum |file_i|)$ parallel scan cost plus optional quarantine encryption.
pub fn run_scan(args: &ScanArgs, quarantine_dir: &Path, json: bool) -> CliResult<u8> {
    let yara = load_yara_rules(&args.rules)?;
    let rules_loaded = yara.rule_count();

    let scan_cfg = ScanConfig {
        max_file_size: args.max_file_size,
        ..ScanConfig::default()
    };

    // Open quarantine vault when needed for isolation or when it already exists for Layer 1 hashes.
    let manager = if args.quarantine || quarantine_dir.join("catalog.db").exists() {
        Some(QuarantineManager::open(quarantine_dir)?)
    } else {
        None
    };

    let mut engine = ScanEngine::new(yara, scan_cfg)?;
    if let Some(ref mgr) = manager {
        engine = engine.with_reputation(mgr.reputation_store()?);
    }

    let summary = engine.scan_directory(&args.target)?;

    let mut quarantined = Vec::new();
    if let Some(ref mgr) = manager {
        for report in &summary.reports {
            if let Err(err) = mgr.record_telemetry(report) {
                warn!(target = %report.target, error = %err, "failed to persist scan telemetry");
            }

            if args.quarantine && report.verdict == Verdict::Malicious {
                let target_path = Path::new(&report.target);
                if target_path.exists() {
                    let record = mgr.quarantine_file(target_path, Some(report), None)?;
                    quarantined.push(QuarantinedActionSummary {
                        quarantine_id: record.id,
                        original_path: record.original_path,
                        threat_name: record.threat_name,
                        sha256: record.sha256,
                    });
                }
            }
        }
    }

    let exit_code = if summary.malicious_count > 0 {
        EXIT_THREAT_FOUND
    } else {
        EXIT_CLEAN
    };

    info!(
        target = %args.target.display(),
        files_scanned = summary.files_scanned,
        malicious = summary.malicious_count,
        suspicious = summary.suspicious_count,
        quarantined = quarantined.len(),
        "scan completed"
    );

    let output = ScanCommandOutput {
        scanned_at: Utc::now().to_rfc3339(),
        rules_loaded,
        summary,
        quarantined,
    };

    if json {
        println!("{}", serde_json::to_string_pretty(&output)?);
    } else {
        print_scan_human(&output);
    }

    Ok(exit_code)
}

/// Executes `quarantine list`, `quarantine restore`, or `quarantine delete`.
///
/// Complexity: $O(N \log N)$ for `list`, $O(|file|)$ for `restore` and `delete`.
pub fn run_quarantine(args: &QuarantineArgs, quarantine_dir: &Path, json: bool) -> CliResult<u8> {
    let manager = QuarantineManager::open(quarantine_dir)?;

    match &args.action {
        QuarantineAction::List { all } => {
            let entries = manager.list(*all)?;
            let output = QuarantineListOutput {
                vault_dir: manager.vault_dir().to_path_buf(),
                count: entries.len(),
                entries,
            };
            if json {
                println!("{}", serde_json::to_string_pretty(&output)?);
            } else {
                print_quarantine_list_human(&output);
            }
        }
        QuarantineAction::Restore {
            id,
            destination,
            force,
        } => {
            let result: RestoreResult = manager.restore(id, destination.as_deref(), *force)?;
            if json {
                println!("{}", serde_json::to_string_pretty(&result)?);
            } else {
                println!(
                    "Restored quarantine entry {} -> {} (sha256: {})",
                    result.id,
                    result.restored_path.display(),
                    result.sha256
                );
            }
        }
        QuarantineAction::Delete { id } => {
            manager.secure_delete(id)?;
            let output = QuarantineDeleteOutput {
                id: id.clone(),
                status: "deleted".to_string(),
            };
            if json {
                println!("{}", serde_json::to_string_pretty(&output)?);
            } else {
                println!("Securely deleted quarantine entry {}", output.id);
            }
        }
    }

    Ok(EXIT_CLEAN)
}

/// Executes the `diagnose` subcommand, validating rule compilation and SQLite WAL health.
///
/// Complexity: $O(R + N \log N)$ where $R$ is total rule source bytes and $N$ active vault entries.
pub fn run_diagnose(args: &DiagnoseArgs, quarantine_dir: &Path, json: bool) -> CliResult<u8> {
    let yara = load_yara_rules(&args.rules)?;
    let manager = QuarantineManager::open(quarantine_dir)?;
    let journal_mode = manager.store().journal_mode()?;
    let active_entries = manager.list(false)?.len();
    let recent_telemetry = manager.recent_telemetry(100)?.len();

    let output = DiagnoseOutput {
        version: env!("CARGO_PKG_VERSION").to_string(),
        rules_dir: args.rules.clone(),
        rules_loaded: yara.rule_count(),
        vault_dir: manager.vault_dir().to_path_buf(),
        sqlite_journal_mode: journal_mode,
        active_quarantine_entries: active_entries,
        recent_telemetry_count: recent_telemetry,
    };

    if json {
        println!("{}", serde_json::to_string_pretty(&output)?);
    } else {
        println!("Aegis EDR Diagnostics (v{})", output.version);
        println!(
            "  YARA-X rules : {} loaded from {}",
            output.rules_loaded,
            output.rules_dir.display()
        );
        println!(
            "  Quarantine   : {} (SQLite mode: {})",
            output.vault_dir.display(),
            output.sqlite_journal_mode
        );
        println!(
            "  Catalog      : {} active quarantined entries, {} recent telemetry events",
            output.active_quarantine_entries, output.recent_telemetry_count
        );
    }

    Ok(EXIT_CLEAN)
}

fn load_yara_rules(rules_dir: &Path) -> CliResult<YaraEngine> {
    if rules_dir.exists() {
        Ok(YaraEngine::from_directory(rules_dir)?)
    } else if rules_dir == Path::new("rules") {
        warn!(
            path = %rules_dir.display(),
            "default rules directory not found; proceeding with structural and heuristic layers only"
        );
        Ok(YaraEngine::empty())
    } else {
        Ok(YaraEngine::from_directory(rules_dir)?)
    }
}

fn print_scan_human(output: &ScanCommandOutput) {
    let s = &output.summary;
    println!(
        "Aegis Scan Summary [{}]: {} scanned | {} clean | {} suspicious | {} malicious | {} errors ({} ms, {} YARA rules)",
        s.root.display(),
        s.files_scanned,
        s.clean_count,
        s.suspicious_count,
        s.malicious_count,
        s.error_count,
        s.duration_ms,
        output.rules_loaded
    );

    for report in &s.reports {
        if report.verdict != Verdict::Clean {
            println!(
                "  [{}] score={:3} entropy={:.2} sha256={} target={} threat={}",
                report.verdict.to_string().to_uppercase(),
                report.score,
                report.metrics.shannon_entropy,
                &report.metrics.sha256[..16],
                report.target,
                report.primary_threat_name()
            );
        }
    }

    for item in &output.quarantined {
        println!(
            "  [QUARANTINED] id={} threat={} original={}",
            item.quarantine_id, item.threat_name, item.original_path
        );
    }

    for err in &s.errors {
        println!("  [ERROR] {}: {}", err.path.display(), err.error);
    }
}

fn print_quarantine_list_human(output: &QuarantineListOutput) {
    println!(
        "Quarantine Vault [{}]: {} entries",
        output.vault_dir.display(),
        output.count
    );
    for entry in &output.entries {
        println!(
            "  {} | {:11} | score={:3} | {} | {} | {}",
            entry.id,
            entry.status,
            entry.score,
            entry.threat_name,
            entry.quarantined_at,
            entry.original_path
        );
    }
}
