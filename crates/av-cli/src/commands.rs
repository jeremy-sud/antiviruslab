//! Command definitions and execution handlers for `av-cli`.

use std::fs;
use std::path::{Path, PathBuf};
use std::sync::Arc;

use av_core::{
    DirectoryScanSummary, RuleUpdateSummary, ScanConfig, ScanEngine, SignedRuleManifest, Verdict,
    YaraEngine, apply_verified_rules_update, generate_feed_keypair, sign_rules_bundle,
    verify_rules_bundle,
};
use av_quarantine::{
    EdrAlertRecord, ForensicBundle, ForensicExportSummary, HashImportSummary, HashReputationEntry,
    QuarantineManager, QuarantineRecord, RestoreResult, TelemetryEvent, TrustedSignerEntry,
    parse_reputation_csv, parse_reputation_json, validate_reputation_fields,
};
use chrono::Utc;
use clap::{Args, Parser, Subcommand, ValueEnum};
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
    about = "Aegis EDR on-demand scanner, encrypted quarantine manager, reputation & rule feed CLI"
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
    /// Manage Layer 1 SQLite WAL hash allowlists and blocklists.
    Hash(HashArgs),
    /// Manage trusted X.509 publisher certificate thumbprints for Authenticode calibration.
    Signer(SignerArgs),
    /// Sign, verify, and atomically update Ed25519-authenticated YARA-X rule bundles.
    Rules(RulesArgs),
    /// Query historical scan telemetry and behavioral EDR alerts stored in SQLite WAL.
    Telemetry(TelemetryArgs),
    /// Export and inspect ChaCha20-Poly1305 encrypted incident-response forensic bundles.
    Forensic(ForensicArgs),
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

/// Bulk hash import file format selector.
#[derive(Debug, Clone, Copy, ValueEnum)]
pub enum ImportFormat {
    /// Infer format from file extension (`.json` vs `.csv`).
    Auto,
    /// Comma-separated rows (`hash_hex,algorithm,classification,label`).
    Csv,
    /// JSON array of objects (`{hash_hex, algorithm, classification, label}`).
    Json,
}

/// Arguments for the `hash` Layer 1 reputation command group.
#[derive(Debug, Args)]
pub struct HashArgs {
    /// Hash reputation operation to perform.
    #[command(subcommand)]
    pub action: HashAction,
}

/// Layer 1 hash allowlist/blocklist subcommands.
#[derive(Debug, Subcommand)]
pub enum HashAction {
    /// Add or update a trusted hash digest on the Layer 1 allowlist.
    Allow {
        /// 64-character hex `SHA-256` or `BLAKE3` digest.
        hash: String,
        /// Digest algorithm (`sha256` or `blake3`).
        #[arg(long, default_value = "sha256")]
        algorithm: String,
        /// Human-readable reason for trusting this artifact.
        #[arg(long, default_value = "manual allowlist")]
        reason: String,
    },
    /// Add or update a malicious hash digest on the Layer 1 blocklist.
    Block {
        /// 64-character hex `SHA-256` or `BLAKE3` digest.
        hash: String,
        /// Digest algorithm (`sha256` or `blake3`).
        #[arg(long, default_value = "sha256")]
        algorithm: String,
        /// Threat label associated with this digest.
        #[arg(long, default_value = "Manual.Blocklist")]
        threat: String,
    },
    /// Remove a hash digest from Layer 1 allowlist/blocklist storage.
    Remove {
        /// 64-character hex digest to remove.
        hash: String,
    },
    /// List Layer 1 hash reputation entries.
    List {
        /// Optional classification filter (`allow` or `block`).
        #[arg(long)]
        classification: Option<String>,
    },
    /// Bulk-import hash reputation entries from a CSV or JSON file atomically.
    Import {
        /// Path to the CSV or JSON file to import.
        file: PathBuf,
        /// File format (`auto`, `csv`, or `json`).
        #[arg(long, value_enum, default_value_t = ImportFormat::Auto)]
        format: ImportFormat,
    },
}

/// Arguments for the `signer` trusted publisher command group.
#[derive(Debug, Args)]
pub struct SignerArgs {
    /// Trusted signer operation to perform.
    #[command(subcommand)]
    pub action: SignerAction,
}

/// Trusted Authenticode X.509 certificate thumbprint subcommands.
#[derive(Debug, Subcommand)]
pub enum SignerAction {
    /// Trust an X.509 certificate `SHA-256` thumbprint for a verified publisher.
    Trust {
        /// 64-character hex `SHA-256` thumbprint of the X.509 DER certificate.
        thumbprint: String,
        /// Human-readable publisher name.
        #[arg(long)]
        publisher: String,
    },
    /// Remove a trusted X.509 certificate thumbprint.
    Remove {
        /// 64-character hex `SHA-256` thumbprint to remove.
        thumbprint: String,
    },
    /// List all trusted X.509 publisher certificates.
    List,
}

/// Arguments for the `rules` Ed25519 signed feed command group.
#[derive(Debug, Args)]
pub struct RulesArgs {
    /// Rule feed operation to execute.
    #[command(subcommand)]
    pub action: RulesAction,
}

/// Signed YARA-X rule feed subcommands.
#[derive(Debug, Subcommand)]
pub enum RulesAction {
    /// Generate a fresh Ed25519 keypair for signing rule feed bundles.
    Keygen,
    /// Pre-compile and sign all `.yar`/`.yara` files inside a bundle directory into `manifest.json`.
    Sign {
        /// Directory containing `.yar`/`.yara` files to sign.
        #[arg(long)]
        bundle: PathBuf,
        /// Feed release version identifier (e.g., `2026.12.30-1`).
        #[arg(long)]
        feed_version: String,
        /// Hex-encoded 32-byte Ed25519 private signing seed.
        #[arg(long, env = "AEGIS_FEED_SECRET_KEY")]
        secret_key: String,
    },
    /// Verify a signed rule bundle's Ed25519 signature and SHA-256 digests without modifying live rules.
    Verify {
        /// Directory containing `manifest.json` and `.yar`/`.yara` files.
        #[arg(long)]
        bundle: PathBuf,
        /// Hex-encoded 32-byte Ed25519 trusted public key.
        #[arg(long, env = "AEGIS_FEED_PUBLIC_KEY")]
        public_key: String,
    },
    /// Verify, pre-compile in staging, and atomically apply a signed rule bundle with rollback.
    Update {
        /// Directory containing `manifest.json` and `.yar`/`.yara` files.
        #[arg(long)]
        bundle: PathBuf,
        /// Hex-encoded 32-byte Ed25519 trusted public key.
        #[arg(long, env = "AEGIS_FEED_PUBLIC_KEY")]
        public_key: String,
        /// Live rules directory to update atomically.
        #[arg(long, env = "AEGIS_RULES_DIR", default_value = "rules")]
        rules: PathBuf,
    },
}

/// Arguments for the `telemetry` incident-response command group.
#[derive(Debug, Args)]
pub struct TelemetryArgs {
    /// Telemetry query operation to execute.
    #[command(subcommand)]
    pub action: TelemetryAction,
}

/// Telemetry & EDR alert query subcommands.
#[derive(Debug, Subcommand)]
pub enum TelemetryAction {
    /// Show the most recent scan telemetry events.
    Tail {
        /// Maximum number of events to return.
        #[arg(long, default_value_t = 20)]
        limit: usize,
        /// Optional verdict filter (`clean`, `suspicious`, `malicious`).
        #[arg(long)]
        verdict: Option<String>,
    },
    /// Query historical scan telemetry filtered by verdict and/or SHA-256 digest.
    Query {
        /// Maximum number of events to return.
        #[arg(long, default_value_t = 50)]
        limit: usize,
        /// Optional verdict filter (`clean`, `suspicious`, `malicious`).
        #[arg(long)]
        verdict: Option<String>,
        /// Optional exact lowercase 64-character `SHA-256` digest filter.
        #[arg(long)]
        sha256: Option<String>,
    },
    /// Query persisted behavioral EDR correlation alerts.
    Alerts {
        /// Maximum number of alerts to return.
        #[arg(long, default_value_t = 20)]
        limit: usize,
        /// Optional severity filter (`low`, `medium`, `high`, `critical`).
        #[arg(long)]
        severity: Option<String>,
        /// Optional exact correlation rule ID filter (e.g., `EDR_WEBSERVER_SHELL_SPAWN`).
        #[arg(long)]
        rule: Option<String>,
    },
}

/// Arguments for the `forensic` encrypted incident bundle command group.
#[derive(Debug, Args)]
pub struct ForensicArgs {
    /// Forensic bundle operation to execute.
    #[command(subcommand)]
    pub action: ForensicAction,
}

/// Encrypted forensic package subcommands.
#[derive(Debug, Subcommand)]
pub enum ForensicAction {
    /// Export quarantine metadata, scan telemetry, and EDR alerts into an AEAD-encrypted bundle.
    Export {
        /// Output file path for the encrypted `.aegis` forensic bundle (`0o600`).
        #[arg(long)]
        output: PathBuf,
        /// Maximum telemetry and alert records included per table.
        #[arg(long, default_value_t = 200)]
        limit: usize,
    },
    /// Decrypt, authenticate (`ChaCha20-Poly1305`), and display an encrypted forensic bundle.
    Inspect {
        /// Path to the encrypted forensic bundle file.
        file: PathBuf,
    },
}

/// Arguments for the `diagnose` subcommand.
#[derive(Debug, Args)]
pub struct DiagnoseArgs {
    /// Directory containing `.yar`/`.yara` YARA-X signature files to validate.
    #[arg(long, env = "AEGIS_RULES_DIR", default_value = "rules")]
    pub rules: PathBuf,
    /// Run the full in-memory self-diagnostic test suite (EICAR, FP guard, W+X ELF, scripts, zip-bomb, AEAD, WAL).
    #[arg(long, default_value_t = false)]
    pub self_test: bool,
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

/// Stable JSON schema version emitted by all `av-cli --json` outputs across `1.x` LTS.
pub const CLI_JSON_SCHEMA_VERSION: u32 = 1;

#[derive(Debug, Serialize)]
struct VersionedJson<'a, T: Serialize> {
    schema_version: u32,
    #[serde(flatten)]
    payload: &'a T,
}

fn print_versioned_json<T: Serialize>(value: &T) -> CliResult<()> {
    let wrapped = VersionedJson {
        schema_version: CLI_JSON_SCHEMA_VERSION,
        payload: value,
    };
    println!("{}", serde_json::to_string_pretty(&wrapped)?);
    Ok(())
}

/// Structured output returned by `av-cli scan`.
#[derive(Debug, Serialize)]
pub struct ScanCommandOutput {
    /// Stable CLI JSON schema version (`1` for `1.x` LTS).
    pub schema_version: u32,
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
    /// Stable CLI JSON schema version (`1` for `1.x` LTS).
    pub schema_version: u32,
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
    /// Stable CLI JSON schema version (`1` for `1.x` LTS).
    pub schema_version: u32,
    /// Deleted quarantine entry UUID.
    pub id: String,
    /// Resulting status string (`deleted`).
    pub status: String,
}

/// Structured output returned by `av-cli hash allow` / `block`.
#[derive(Debug, Serialize)]
pub struct HashUpsertOutput {
    /// Stable CLI JSON schema version (`1` for `1.x` LTS).
    pub schema_version: u32,
    /// Normalized lowercase 64-character hex digest.
    pub hash_hex: String,
    /// Normalized digest algorithm (`sha256` or `blake3`).
    pub algorithm: String,
    /// Classification (`allow` or `block`).
    pub classification: String,
    /// Label or reason stored alongside the digest.
    pub label: String,
}

/// Structured output returned by `av-cli hash remove`.
#[derive(Debug, Serialize)]
pub struct HashRemoveOutput {
    /// Stable CLI JSON schema version (`1` for `1.x` LTS).
    pub schema_version: u32,
    /// Normalized lowercase digest requested for removal.
    pub hash_hex: String,
    /// `true` if a row existed and was removed.
    pub removed: bool,
}

/// Structured output returned by `av-cli hash list`.
#[derive(Debug, Serialize)]
pub struct HashListOutput {
    /// Stable CLI JSON schema version (`1` for `1.x` LTS).
    pub schema_version: u32,
    /// Total matching entries returned.
    pub count: usize,
    /// Layer 1 hash reputation entries.
    pub entries: Vec<HashReputationEntry>,
}

/// Structured output returned by `av-cli signer list`.
#[derive(Debug, Serialize)]
pub struct SignerListOutput {
    /// Stable CLI JSON schema version (`1` for `1.x` LTS).
    pub schema_version: u32,
    /// Total trusted signers registered.
    pub count: usize,
    /// Trusted X.509 publisher certificate entries.
    pub entries: Vec<TrustedSignerEntry>,
}

/// Structured output returned by `av-cli signer remove`.
#[derive(Debug, Serialize)]
pub struct SignerRemoveOutput {
    /// Stable CLI JSON schema version (`1` for `1.x` LTS).
    pub schema_version: u32,
    /// Normalized lowercase thumbprint requested for removal.
    pub thumbprint_sha256: String,
    /// `true` if a matching trusted signer was removed.
    pub removed: bool,
}

/// Structured output returned by `av-cli rules keygen`.
#[derive(Debug, Serialize)]
pub struct RulesKeygenOutput {
    /// Stable CLI JSON schema version (`1` for `1.x` LTS).
    pub schema_version: u32,
    /// Hex-encoded 32-byte Ed25519 public verifying key (safe to distribute).
    pub public_key_hex: String,
    /// Hex-encoded 32-byte Ed25519 private signing seed (keep offline and restricted).
    pub secret_key_hex: String,
}

/// Structured output returned by `av-cli telemetry tail` / `query`.
#[derive(Debug, Serialize)]
pub struct TelemetryListOutput {
    /// Stable CLI JSON schema version (`1` for `1.x` LTS).
    pub schema_version: u32,
    /// Total matching scan telemetry records returned.
    pub count: usize,
    /// Scan telemetry events ordered newest-first.
    pub events: Vec<TelemetryEvent>,
}

/// Structured output returned by `av-cli telemetry alerts`.
#[derive(Debug, Serialize)]
pub struct EdrAlertsOutput {
    /// Stable CLI JSON schema version (`1` for `1.x` LTS).
    pub schema_version: u32,
    /// Total matching behavioral EDR alerts returned.
    pub count: usize,
    /// Behavioral EDR correlation alerts ordered newest-first.
    pub alerts: Vec<EdrAlertRecord>,
}

/// Structured output returned by `av-cli diagnose`.
#[derive(Debug, Serialize)]
pub struct DiagnoseOutput {
    /// Stable CLI JSON schema version (`1` for `1.x` LTS).
    pub schema_version: u32,
    /// Crate version string.
    pub version: String,
    /// Host operating system (`linux`, `windows`, `macos`, ...).
    pub platform_os: String,
    /// Host CPU architecture (`x86_64`, `aarch64`, ...).
    pub platform_arch: String,
    /// Active vault ACL enforcement mechanism (`unix_posix0600` or `windows_ntfs_owner_only`).
    pub vault_acl_mode: av_quarantine::VaultAclMode,
    /// Current on-disk bytes occupied by the quarantine vault.
    pub vault_disk_bytes: u64,
    /// Active SQLite catalog migration schema version (`PRAGMA user_version`).
    pub sqlite_schema_version: u32,
    /// Path checked for YARA-X rules.
    pub rules_dir: PathBuf,
    /// Number of YARA-X rules compiled cleanly.
    pub rules_loaded: usize,
    /// Path of the quarantine vault.
    pub vault_dir: PathBuf,
    /// Active SQLite journal mode (expected `"wal"`).
    pub sqlite_journal_mode: String,
    /// Count of currently isolated quarantine samples.
    pub active_quarantine_entries: usize,
    /// Count of Layer 1 reputation entries stored in SQLite.
    pub reputation_entries: usize,
    /// Count of trusted X.509 publisher certificates stored in SQLite.
    pub trusted_signers: usize,
    /// Recent telemetry event count sampled from SQLite.
    pub recent_telemetry_count: usize,
    /// Optional live self-diagnostic test suite report (populated when `--self-test` is passed).
    #[serde(skip_serializing_if = "Option::is_none")]
    pub self_test: Option<av_core::SelfTestReport>,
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

    let manager = if args.quarantine || quarantine_dir.join("catalog.db").exists() {
        Some(QuarantineManager::open(quarantine_dir)?)
    } else {
        None
    };

    let mut engine = ScanEngine::new(yara, scan_cfg)?;
    if let Some(ref mgr) = manager {
        let rep = mgr.reputation_store()?;
        let rep_for_hashes = Arc::clone(&rep);
        engine = engine
            .with_reputation(rep_for_hashes)
            .with_trusted_signers(rep);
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
        schema_version: CLI_JSON_SCHEMA_VERSION,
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
                schema_version: CLI_JSON_SCHEMA_VERSION,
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
                print_versioned_json(&result)?;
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
                schema_version: CLI_JSON_SCHEMA_VERSION,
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

/// Executes Layer 1 hash reputation management (`allow`, `block`, `remove`, `list`, `import`).
///
/// Complexity: $O(\log N)$ for single upsert/remove; $O(M \log(N + M))$ for bulk imports.
pub fn run_hash(args: &HashArgs, quarantine_dir: &Path, json: bool) -> CliResult<u8> {
    let manager = QuarantineManager::open(quarantine_dir)?;

    match &args.action {
        HashAction::Allow {
            hash,
            algorithm,
            reason,
        } => {
            let (digest, algo, class) = validate_reputation_fields(hash, algorithm, "allow")?;
            manager.store().upsert_allowlist(&digest, &algo, reason)?;
            let output = HashUpsertOutput {
                schema_version: CLI_JSON_SCHEMA_VERSION,
                hash_hex: digest,
                algorithm: algo,
                classification: class,
                label: reason.clone(),
            };
            if json {
                println!("{}", serde_json::to_string_pretty(&output)?);
            } else {
                println!(
                    "Allowlisted {} ({}) — {}",
                    output.hash_hex, output.algorithm, output.label
                );
            }
        }
        HashAction::Block {
            hash,
            algorithm,
            threat,
        } => {
            let (digest, algo, class) = validate_reputation_fields(hash, algorithm, "block")?;
            manager.store().upsert_blocklist(&digest, &algo, threat)?;
            let output = HashUpsertOutput {
                schema_version: CLI_JSON_SCHEMA_VERSION,
                hash_hex: digest,
                algorithm: algo,
                classification: class,
                label: threat.clone(),
            };
            if json {
                println!("{}", serde_json::to_string_pretty(&output)?);
            } else {
                println!(
                    "Blocklisted {} ({}) — {}",
                    output.hash_hex, output.algorithm, output.label
                );
            }
        }
        HashAction::Remove { hash } => {
            let normalized = hash.trim().to_ascii_lowercase();
            let removed = manager.store().remove_reputation(&normalized)?;
            let output = HashRemoveOutput {
                schema_version: CLI_JSON_SCHEMA_VERSION,
                hash_hex: normalized,
                removed,
            };
            if json {
                println!("{}", serde_json::to_string_pretty(&output)?);
            } else if output.removed {
                println!("Removed hash {} from Layer 1 reputation", output.hash_hex);
            } else {
                println!(
                    "Hash {} was not present in Layer 1 reputation",
                    output.hash_hex
                );
            }
        }
        HashAction::List { classification } => {
            let entries = manager.store().list_reputation(classification.as_deref())?;
            let output = HashListOutput {
                schema_version: CLI_JSON_SCHEMA_VERSION,
                count: entries.len(),
                entries,
            };
            if json {
                println!("{}", serde_json::to_string_pretty(&output)?);
            } else {
                println!("Layer 1 Hash Reputation: {} entries", output.count);
                for entry in &output.entries {
                    println!(
                        "  {:5} | {:6} | {} | {} | {}",
                        entry.classification,
                        entry.algorithm,
                        entry.hash_hex,
                        entry.label,
                        entry.updated_at
                    );
                }
            }
        }
        HashAction::Import { file, format } => {
            let content = fs::read_to_string(file)?;
            let resolved_format = match format {
                ImportFormat::Auto => {
                    if file
                        .extension()
                        .and_then(|e| e.to_str())
                        .is_some_and(|e| e.eq_ignore_ascii_case("json"))
                    {
                        ImportFormat::Json
                    } else {
                        ImportFormat::Csv
                    }
                }
                other => *other,
            };

            let (rows, skipped) = match resolved_format {
                ImportFormat::Json => (parse_reputation_json(&content)?, 0),
                ImportFormat::Csv | ImportFormat::Auto => parse_reputation_csv(&content)?,
            };

            let mut summary: HashImportSummary = manager.store().import_reputation_batch(&rows)?;
            summary.skipped = skipped;
            if json {
                print_versioned_json(&summary)?;
            } else {
                println!(
                    "Imported {} Layer 1 hash reputation entries (skipped {} blank/header/comment lines)",
                    summary.imported, summary.skipped
                );
            }
        }
    }

    Ok(EXIT_CLEAN)
}

/// Executes trusted X.509 publisher certificate management (`trust`, `remove`, `list`).
///
/// Complexity: $O(\log N)$ for `trust`/`remove`; $O(N \log N)$ for `list`.
pub fn run_signer(args: &SignerArgs, quarantine_dir: &Path, json: bool) -> CliResult<u8> {
    let manager = QuarantineManager::open(quarantine_dir)?;

    match &args.action {
        SignerAction::Trust {
            thumbprint,
            publisher,
        } => {
            let entry = manager
                .store()
                .upsert_trusted_signer(thumbprint, publisher)?;
            if json {
                print_versioned_json(&entry)?;
            } else {
                println!(
                    "Trusted signer '{}' (sha256={})",
                    entry.publisher_name, entry.thumbprint_sha256
                );
            }
        }
        SignerAction::Remove { thumbprint } => {
            let normalized = thumbprint.trim().to_ascii_lowercase();
            let removed = manager.store().remove_trusted_signer(&normalized)?;
            let output = SignerRemoveOutput {
                schema_version: CLI_JSON_SCHEMA_VERSION,
                thumbprint_sha256: normalized,
                removed,
            };
            if json {
                println!("{}", serde_json::to_string_pretty(&output)?);
            } else if output.removed {
                println!("Removed trusted signer {}", output.thumbprint_sha256);
            } else {
                println!(
                    "Trusted signer {} was not registered",
                    output.thumbprint_sha256
                );
            }
        }
        SignerAction::List => {
            let entries = manager.store().list_trusted_signers()?;
            let output = SignerListOutput {
                schema_version: CLI_JSON_SCHEMA_VERSION,
                count: entries.len(),
                entries,
            };
            if json {
                println!("{}", serde_json::to_string_pretty(&output)?);
            } else {
                println!("Trusted X.509 Signers: {} entries", output.count);
                for entry in &output.entries {
                    println!(
                        "  {} | {} | {}",
                        entry.thumbprint_sha256, entry.publisher_name, entry.added_at
                    );
                }
            }
        }
    }

    Ok(EXIT_CLEAN)
}

/// Executes Ed25519 rule feed signing, verification, and atomic update commands.
///
/// Complexity: $O(1)$ for `keygen`; $O(\sum |file_i|)$ for `sign`, `verify`, and `update`.
pub fn run_rules(args: &RulesArgs, json: bool) -> CliResult<u8> {
    match &args.action {
        RulesAction::Keygen => {
            let pair = generate_feed_keypair()?;
            let output = RulesKeygenOutput {
                schema_version: CLI_JSON_SCHEMA_VERSION,
                public_key_hex: pair.public_key_hex,
                secret_key_hex: pair.secret_key_hex.to_string(),
            };
            if json {
                println!("{}", serde_json::to_string_pretty(&output)?);
            } else {
                println!("Generated Ed25519 rule feed keypair:");
                println!("  public_key_hex : {}", output.public_key_hex);
                println!("  secret_key_hex : {}", output.secret_key_hex);
            }
        }
        RulesAction::Sign {
            bundle,
            feed_version,
            secret_key,
        } => {
            let manifest: SignedRuleManifest = sign_rules_bundle(bundle, feed_version, secret_key)?;
            if json {
                println!("{}", serde_json::to_string_pretty(&manifest)?);
            } else {
                println!(
                    "Signed rule bundle '{}' (feed_version={}, files={})",
                    bundle.display(),
                    manifest.feed_version,
                    manifest.files.len()
                );
            }
        }
        RulesAction::Verify { bundle, public_key } => {
            let manifest: SignedRuleManifest = verify_rules_bundle(bundle, public_key)?;
            if json {
                println!("{}", serde_json::to_string_pretty(&manifest)?);
            } else {
                println!(
                    "Verified rule bundle '{}' (feed_version={}, files={})",
                    bundle.display(),
                    manifest.feed_version,
                    manifest.files.len()
                );
            }
        }
        RulesAction::Update {
            bundle,
            public_key,
            rules,
        } => {
            let summary: RuleUpdateSummary =
                apply_verified_rules_update(bundle, rules, public_key)?;
            if json {
                print_versioned_json(&summary)?;
            } else {
                println!(
                    "Atomically updated rules in '{}' to feed_version={} ({} files, {} compiled rules)",
                    summary.rules_dir.display(),
                    summary.feed_version,
                    summary.files_installed,
                    summary.rules_compiled
                );
            }
        }
    }

    Ok(EXIT_CLEAN)
}

/// Executes `telemetry tail`, `telemetry query`, and `telemetry alerts`.
///
/// Complexity: $O(N)$ bounded by `limit`.
pub fn run_telemetry(args: &TelemetryArgs, quarantine_dir: &Path, json: bool) -> CliResult<u8> {
    let manager = QuarantineManager::open(quarantine_dir)?;

    match &args.action {
        TelemetryAction::Tail { limit, verdict } => {
            let events = manager.query_telemetry(*limit, verdict.as_deref(), None)?;
            emit_telemetry_output(events, json)?;
        }
        TelemetryAction::Query {
            limit,
            verdict,
            sha256,
        } => {
            let events = manager.query_telemetry(*limit, verdict.as_deref(), sha256.as_deref())?;
            emit_telemetry_output(events, json)?;
        }
        TelemetryAction::Alerts {
            limit,
            severity,
            rule,
        } => {
            let alerts = manager.query_edr_alerts(*limit, severity.as_deref(), rule.as_deref())?;
            let output = EdrAlertsOutput {
                schema_version: CLI_JSON_SCHEMA_VERSION,
                count: alerts.len(),
                alerts,
            };
            if json {
                println!("{}", serde_json::to_string_pretty(&output)?);
            } else {
                println!("EDR Behavioral Alerts: {} entries", output.count);
                for alert in &output.alerts {
                    println!(
                        "  [{}] score={:3} pid={} comm={} rule={} at={} — {}",
                        alert.severity.to_uppercase(),
                        alert.score,
                        alert.pid,
                        alert.comm,
                        alert.rule_id,
                        alert.observed_at,
                        alert.title
                    );
                }
            }
        }
    }

    Ok(EXIT_CLEAN)
}

fn emit_telemetry_output(events: Vec<TelemetryEvent>, json: bool) -> CliResult<()> {
    let output = TelemetryListOutput {
        schema_version: CLI_JSON_SCHEMA_VERSION,
        count: events.len(),
        events,
    };
    if json {
        println!("{}", serde_json::to_string_pretty(&output)?);
    } else {
        println!("Scan Telemetry: {} events", output.count);
        for ev in &output.events {
            println!(
                "  #{} [{}] score={:3} {} {} ({})",
                ev.id,
                ev.verdict.to_uppercase(),
                ev.score,
                ev.threat_name,
                ev.target,
                ev.recorded_at
            );
        }
    }
    Ok(())
}

/// Executes `forensic export` and `forensic inspect` using the vault's `ChaCha20-Poly1305` key.
///
/// Complexity: $O(N)$ serialization/encryption or decryption time.
pub fn run_forensic(args: &ForensicArgs, quarantine_dir: &Path, json: bool) -> CliResult<u8> {
    let manager = QuarantineManager::open(quarantine_dir)?;

    match &args.action {
        ForensicAction::Export { output, limit } => {
            let summary: ForensicExportSummary = manager.export_forensic_bundle(output, *limit)?;
            if json {
                print_versioned_json(&summary)?;
            } else {
                println!(
                    "Exported encrypted forensic bundle -> {} ({} bytes, sha256={}, {} quarantine, {} telemetry, {} EDR alerts)",
                    summary.output_path.display(),
                    summary.ciphertext_bytes,
                    summary.ciphertext_sha256,
                    summary.quarantine_entries,
                    summary.scan_telemetry,
                    summary.edr_alerts
                );
            }
        }
        ForensicAction::Inspect { file } => {
            let bundle: ForensicBundle = manager.decrypt_forensic_bundle(file)?;
            if json {
                println!("{}", serde_json::to_string_pretty(&bundle)?);
            } else {
                println!(
                    "Aegis Forensic Bundle (schema v{}, exported_at={})",
                    bundle.schema_version, bundle.exported_at
                );
                println!("  Vault              : {}", bundle.vault_dir);
                println!("  Quarantine entries : {}", bundle.quarantine_entries.len());
                println!("  Scan telemetry     : {}", bundle.scan_telemetry.len());
                println!("  EDR alerts         : {}", bundle.edr_alerts.len());
                println!("  Trusted signers    : {}", bundle.trusted_signers.len());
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
    let sqlite_schema_version = manager.store().schema_version()?;
    let active_entries = manager.list(false)?.len();
    let reputation_entries = manager.store().list_reputation(None)?.len();
    let trusted_signers = manager.store().list_trusted_signers()?.len();
    let recent_telemetry = manager.recent_telemetry(100)?.len();

    let rules_loaded = yara.rule_count();
    let self_test = if args.self_test {
        let started = std::time::Instant::now();
        let engine = ScanEngine::new(yara, ScanConfig::default())?;
        let mut checks = av_core::run_core_self_checks(&engine);
        checks.extend(manager.run_vault_self_checks());
        let elapsed = u64::try_from(started.elapsed().as_millis()).unwrap_or(u64::MAX);
        Some(av_core::SelfTestReport::from_checks(checks, elapsed))
    } else {
        None
    };

    let all_passed = self_test.as_ref().is_none_or(|st| st.passed);

    let output = DiagnoseOutput {
        schema_version: CLI_JSON_SCHEMA_VERSION,
        version: env!("CARGO_PKG_VERSION").to_string(),
        platform_os: std::env::consts::OS.to_string(),
        platform_arch: std::env::consts::ARCH.to_string(),
        vault_acl_mode: av_quarantine::active_vault_acl_mode(),
        vault_disk_bytes: manager.vault_disk_usage_bytes(),
        sqlite_schema_version,
        rules_dir: args.rules.clone(),
        rules_loaded,
        vault_dir: manager.vault_dir().to_path_buf(),
        sqlite_journal_mode: journal_mode,
        active_quarantine_entries: active_entries,
        reputation_entries,
        trusted_signers,
        recent_telemetry_count: recent_telemetry,
        self_test,
    };

    if json {
        println!("{}", serde_json::to_string_pretty(&output)?);
    } else {
        println!(
            "Aegis EDR Diagnostics (v{} — {}/{})",
            output.version, output.platform_os, output.platform_arch
        );
        println!(
            "  YARA-X rules : {} loaded from {}",
            output.rules_loaded,
            output.rules_dir.display()
        );
        println!(
            "  Quarantine   : {} (SQLite mode: {}, ACL: {:?}, {} bytes)",
            output.vault_dir.display(),
            output.sqlite_journal_mode,
            output.vault_acl_mode,
            output.vault_disk_bytes
        );
        println!(
            "  Catalog      : {} active quarantined entries, {} Layer 1 hashes, {} recent telemetry events",
            output.active_quarantine_entries,
            output.reputation_entries,
            output.recent_telemetry_count
        );
        if let Some(ref st) = output.self_test {
            println!(
                "  Self-Test    : {}/{} passed ({} ms) [{}]",
                st.checks_passed,
                st.checks_total,
                st.duration_ms,
                if st.passed { "PASS" } else { "FAIL" }
            );
            for chk in &st.checks {
                println!(
                    "    [{}] {} — {}",
                    if chk.passed { "OK" } else { "FAIL" },
                    chk.id,
                    chk.detail
                );
            }
        }
    }

    Ok(if all_passed { EXIT_CLEAN } else { 1 })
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
