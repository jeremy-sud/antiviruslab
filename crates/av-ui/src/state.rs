//! Shared runtime state, low-footprint resource metrics, and configuration for `av-ui`.

use std::net::SocketAddr;
use std::path::PathBuf;
use std::sync::{Arc, RwLock};

use av_core::{ScanConfig, ScanEngine, SinglePassAnalyzer, VerdictCache, YaraEngine};
use av_quarantine::QuarantineManager;
use serde::{Deserialize, Serialize};
use tracing::{info, warn};
use walkdir::WalkDir;

use crate::error::{UiError, UiResult};
use crate::modes::{PreferencesStore, ProtectionMode};
use crate::protection::{
    DEFAULT_WATCH_POLL_INTERVAL_MS, ProtectionController, discover_default_watch_dirs,
};
use crate::scheduler::ScanScheduler;

/// Default loopback bind address for the local Aegis interface.
pub const DEFAULT_UI_BIND_ADDR: &str = "127.0.0.1:8787";

/// Lightweight default maximum file size scanned in memory (32 MiB) to keep RAM usage low.
pub const DEFAULT_UI_MAX_FILE_SIZE: u64 = 32 * 1024 * 1024;

/// Lightweight default LRU verdict cache capacity (512 entries) to bound resident memory.
pub const DEFAULT_UI_CACHE_CAPACITY: usize = 512;

/// Configuration for the local Aegis Antivirus interface and automatic protection engine.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct UiConfig {
    /// Socket address to bind (must be loopback unless `allow_remote == true`).
    pub bind_addr: SocketAddr,
    /// Explicit opt-in allowing non-loopback network binding (defaults to `false`).
    pub allow_remote: bool,
    /// Directory containing `.yar`/`.yara` YARA-X rules.
    pub rules_dir: PathBuf,
    /// Directory hosting the encrypted quarantine vault and SQLite WAL catalog.
    pub quarantine_dir: PathBuf,
    /// Maximum single file size scanned in bytes (default: 32 MiB for low RAM footprint).
    pub max_file_size: u64,
    /// Bounded LRU verdict cache capacity (default: 512 entries for low RAM footprint).
    pub verdict_cache_capacity: usize,
    /// Directories protected automatically in real time.
    pub watch_dirs: Vec<PathBuf>,
    /// Start with real-time automatic protection enabled (defaults to `true`).
    pub auto_protect: bool,
    /// Automatically isolate malicious files detected in real time (defaults to `true`).
    pub auto_quarantine: bool,
    /// Polling fallback interval in milliseconds when `fanotify` is unavailable.
    pub poll_interval_ms: u64,
}

impl UiConfig {
    /// Validates bind address policy (loopback enforcement) and capacity limits.
    ///
    /// Complexity: $O(1)$ time and space.
    pub fn validate(&self) -> UiResult<()> {
        if !self.bind_addr.ip().is_loopback() && !self.allow_remote {
            return Err(UiError::NonLoopbackForbidden(self.bind_addr));
        }
        if self.max_file_size == 0 || self.verdict_cache_capacity == 0 {
            return Err(UiError::InvalidConfig(
                "max_file_size and verdict_cache_capacity must be strictly positive".to_string(),
            ));
        }
        Ok(())
    }
}

/// Real-time memory and disk footprint metrics reported to the user interface.
#[derive(Debug, Clone, Copy, Serialize, Deserialize)]
pub struct ResourceMetrics {
    /// Current process resident memory (RSS) in bytes (`None` if unavailable on platform).
    pub ram_rss_bytes: Option<u64>,
    /// Total disk space currently used by the quarantine vault and SQLite database in bytes.
    pub disk_vault_bytes: u64,
    /// Current number of cached file verdicts held in RAM.
    pub cache_entries: usize,
    /// Configured upper bound on cached verdicts.
    pub cache_capacity: usize,
    /// Maximum single file size scanned in bytes.
    pub max_file_size_bytes: u64,
}

/// Metadata for a single `.yar`/`.yara` file discovered in the rules directory.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct RuleFileSummary {
    /// Relative path inside `rules_dir`.
    pub relative_path: String,
    /// File size in bytes.
    pub size_bytes: u64,
    /// Lowercase hex `SHA-256` digest of the rule source file.
    pub sha256: String,
}

/// Thread-safe application state shared across HTTP handlers and automatic protection.
pub struct UiState {
    config: UiConfig,
    engine: Arc<RwLock<ScanEngine>>,
    cache: Arc<VerdictCache>,
    quarantine: Arc<QuarantineManager>,
    protection: Arc<ProtectionController>,
    scheduler: Arc<ScanScheduler>,
    preferences: Arc<PreferencesStore>,
    session_token: String,
}

impl UiState {
    /// Initializes [`UiState`], generating a 256-bit CSPRNG anti-CSRF session token,
    /// compiling YARA-X rules, opening SQLite WAL quarantine storage, and wiring Layer 1
    /// reputation, trusted signers, bounded [`VerdictCache`], [`ProtectionController`],
    /// [`ScanScheduler`], and [`PreferencesStore`].
    ///
    /// Complexity: $O(R)$ where $R$ is total rule source bytes compiled.
    pub fn new(config: UiConfig) -> UiResult<Self> {
        config.validate()?;
        let quarantine = Arc::new(QuarantineManager::open(&config.quarantine_dir)?);
        let cache = Arc::new(VerdictCache::new(config.verdict_cache_capacity));
        let preferences = Arc::new(PreferencesStore::open(&config.quarantine_dir));
        let active_mode = preferences.get()?.mode;
        let engine = build_scan_engine(&config, active_mode, &quarantine, &cache)?;
        let session_token = generate_session_token()?;
        let protection = Arc::new(ProtectionController::new(
            config.auto_protect,
            config.auto_quarantine,
            config.poll_interval_ms,
            config.watch_dirs.clone(),
        ));
        let scheduler = Arc::new(ScanScheduler::new(&config.quarantine_dir));

        info!(
            bind_addr = %config.bind_addr,
            rules_dir = %config.rules_dir.display(),
            rules_loaded = engine.yara_rule_count(),
            quarantine_dir = %config.quarantine_dir.display(),
            auto_protect = config.auto_protect,
            mode = ?active_mode,
            watched_dirs = config.watch_dirs.len(),
            "initialized Aegis UI state"
        );

        Ok(Self {
            config,
            engine: Arc::new(RwLock::new(engine)),
            cache,
            quarantine,
            protection,
            scheduler,
            preferences,
            session_token,
        })
    }

    /// Returns the 256-bit hex anti-CSRF session token required in `X-Aegis-Token`.
    ///
    /// Complexity: $O(1)$ time and space.
    pub fn session_token(&self) -> &str {
        &self.session_token
    }

    /// Returns a reference to the active [`UiConfig`].
    ///
    /// Complexity: $O(1)$ time and space.
    pub const fn config(&self) -> &UiConfig {
        &self.config
    }

    /// Returns a shared handle to [`QuarantineManager`].
    ///
    /// Complexity: $O(1)$ time and space.
    pub fn quarantine(&self) -> Arc<QuarantineManager> {
        Arc::clone(&self.quarantine)
    }

    /// Returns a shared handle to [`VerdictCache`].
    ///
    /// Complexity: $O(1)$ time and space.
    pub fn cache(&self) -> Arc<VerdictCache> {
        Arc::clone(&self.cache)
    }

    /// Returns a shared handle to the real-time [`ProtectionController`].
    ///
    /// Complexity: $O(1)$ time and space.
    pub fn protection(&self) -> Arc<ProtectionController> {
        Arc::clone(&self.protection)
    }

    /// Returns a shared handle to the automatic [`ScanScheduler`].
    ///
    /// Complexity: $O(1)$ time and space.
    pub fn scheduler(&self) -> Arc<ScanScheduler> {
        Arc::clone(&self.scheduler)
    }

    /// Returns a shared handle to persisted [`PreferencesStore`].
    ///
    /// Complexity: $O(1)$ time and space.
    pub fn preferences(&self) -> Arc<PreferencesStore> {
        Arc::clone(&self.preferences)
    }

    /// Collects live RAM (RSS) and on-disk vault size metrics.
    ///
    /// Complexity: $O(N)$ over files in `quarantine_dir` + $O(1)$ `/proc/self/status` read.
    pub fn resource_metrics(&self) -> ResourceMetrics {
        let stats = self.cache.stats();
        let active_max_file = self
            .engine
            .read()
            .map(|e| e.config().max_file_size)
            .unwrap_or(self.config.max_file_size);
        ResourceMetrics {
            ram_rss_bytes: current_process_rss_bytes(),
            disk_vault_bytes: self.quarantine.vault_disk_usage_bytes(),
            cache_entries: stats.entries,
            cache_capacity: stats.capacity,
            max_file_size_bytes: active_max_file,
        }
    }

    /// Rebuilds the active [`ScanEngine`] applying the thresholds and file-size bounds
    /// of `mode` and invalidates [`VerdictCache`] cleanly.
    ///
    /// Complexity: $O(R)$ rule compilation time.
    pub fn apply_mode_change(&self, mode: ProtectionMode) -> UiResult<u64> {
        let updated = build_scan_engine(&self.config, mode, &self.quarantine, &self.cache)?;
        let mut guard = self.engine.write().map_err(|_| UiError::LockPoisoned)?;
        *guard = updated;
        let generation = self.cache.invalidate_all();
        info!(
            ?mode,
            cache_generation = generation,
            "applied protection mode profile to engine"
        );
        Ok(generation)
    }

    /// Clones a lightweight snapshot of the active [`ScanEngine`] ($O(1)$ `Arc` clones).
    ///
    /// Complexity: $O(1)$ time and space.
    pub fn engine_snapshot(&self) -> UiResult<ScanEngine> {
        let guard = self.engine.read().map_err(|_| UiError::LockPoisoned)?;
        Ok(guard.clone())
    }

    /// Recompiles YARA-X rules from `config.rules_dir`, swaps [`ScanEngine`] atomically,
    /// and invalidates [`VerdictCache`]. Returns `(rules_loaded, cache_generation)`.
    ///
    /// Complexity: $O(R)$ compilation time.
    pub fn reload_rules(&self) -> UiResult<(usize, u64)> {
        let active_mode = self.preferences.get()?.mode;
        let updated = build_scan_engine(&self.config, active_mode, &self.quarantine, &self.cache)?;
        let count = updated.yara_rule_count();
        let mut guard = self.engine.write().map_err(|_| UiError::LockPoisoned)?;
        *guard = updated;
        let generation = self.cache.invalidate_all();
        info!(
            rules_loaded = count,
            cache_generation = generation,
            "reloaded YARA-X rules from UI console"
        );
        Ok((count, generation))
    }

    /// Lists all `.yar`/`.yara` rule files currently stored under `config.rules_dir`.
    ///
    /// Complexity: $O(\sum |rule\_file_i|)$ for deterministic listing and `SHA-256` hashing.
    pub fn list_rule_files(&self) -> Vec<RuleFileSummary> {
        if !self.config.rules_dir.exists() {
            return Vec::new();
        }
        let mut files = Vec::new();
        for entry_res in WalkDir::new(&self.config.rules_dir).follow_links(false) {
            let Ok(entry) = entry_res else {
                continue;
            };
            if !entry.file_type().is_file() {
                continue;
            }
            let path = entry.path();
            let is_yara = path
                .extension()
                .and_then(|e| e.to_str())
                .is_some_and(|e| e.eq_ignore_ascii_case("yar") || e.eq_ignore_ascii_case("yara"));
            if !is_yara {
                continue;
            }
            let rel = path
                .strip_prefix(&self.config.rules_dir)
                .map(|p| p.display().to_string())
                .unwrap_or_else(|_| path.display().to_string());
            if let Ok(metrics) = SinglePassAnalyzer::analyze_file(path, Some(8 * 1024 * 1024)) {
                files.push(RuleFileSummary {
                    relative_path: rel,
                    size_bytes: metrics.size_bytes,
                    sha256: metrics.sha256,
                });
            }
        }
        files.sort_by(|a, b| a.relative_path.cmp(&b.relative_path));
        files
    }
}

/// Builds a lightweight default [`UiConfig`] bound to `127.0.0.1:8787` with automatic
/// real-time protection enabled on common user directories.
///
/// Complexity: $O(1)$ time and space.
pub fn default_ui_config(rules_dir: PathBuf, quarantine_dir: PathBuf) -> UiConfig {
    UiConfig {
        bind_addr: SocketAddr::from(([127, 0, 0, 1], 8787)),
        allow_remote: false,
        rules_dir,
        quarantine_dir,
        max_file_size: DEFAULT_UI_MAX_FILE_SIZE,
        verdict_cache_capacity: DEFAULT_UI_CACHE_CAPACITY,
        watch_dirs: discover_default_watch_dirs(),
        auto_protect: true,
        auto_quarantine: true,
        poll_interval_ms: DEFAULT_WATCH_POLL_INTERVAL_MS,
    }
}

/// Reads current process resident memory (`VmRSS`) in bytes from `/proc/self/status` on Linux.
///
/// Complexity: $O(1)$ tiny virtual procfs file read.
pub fn current_process_rss_bytes() -> Option<u64> {
    #[cfg(target_os = "linux")]
    {
        let status = std::fs::read_to_string("/proc/self/status").ok()?;
        for line in status.lines() {
            if let Some(rest) = line.strip_prefix("VmRSS:") {
                let kib = rest.split_whitespace().next()?.parse::<u64>().ok()?;
                return kib.checked_mul(1024);
            }
        }
        None
    }
    #[cfg(not(target_os = "linux"))]
    {
        None
    }
}

fn build_scan_engine(
    config: &UiConfig,
    mode: ProtectionMode,
    quarantine: &QuarantineManager,
    cache: &Arc<VerdictCache>,
) -> UiResult<ScanEngine> {
    let yara = if config.rules_dir.exists() {
        YaraEngine::from_directory(&config.rules_dir)?
    } else {
        warn!(
            rules_dir = %config.rules_dir.display(),
            "rules directory not found; starting UI engine with structural and heuristic layers only"
        );
        YaraEngine::empty()
    };

    let profile = mode.profile();
    let effective_max_size = if mode == ProtectionMode::Balanced {
        config.max_file_size
    } else {
        profile.max_file_size_bytes
    };
    let scan_cfg = ScanConfig {
        max_file_size: effective_max_size,
        suspicious_threshold: profile.suspicious_threshold,
        malicious_threshold: profile.malicious_threshold,
        ..ScanConfig::default()
    };
    let rep = quarantine.reputation_store()?;
    let rep_for_hashes = Arc::clone(&rep);
    let engine = ScanEngine::new(yara, scan_cfg)?
        .with_reputation(rep_for_hashes)
        .with_trusted_signers(rep)
        .with_verdict_cache(Arc::clone(cache));
    Ok(engine)
}

fn generate_session_token() -> UiResult<String> {
    let mut bytes = [0u8; 32];
    getrandom::fill(&mut bytes).map_err(|err| UiError::Entropy(err.to_string()))?;
    Ok(hex::encode(bytes))
}
