//! `av-daemon`: Asynchronous background scanning daemon library for Aegis EDR.
//!
//! Connects [`av_monitor::FileMonitor`] (native Linux `fanotify` or portable polling fallback)
//! to a bounded `tokio` event queue, executes CPU-bound layered scanning (`av-core`) inside
//! `spawn_blocking` accelerated by [`av_core::VerdictCache`], logs structured telemetry into
//! SQLite WAL, supports live `SIGHUP` rule hot-reloads, and optionally auto-quarantines
//! malicious files via [`av_quarantine::QuarantineManager`].

pub mod error;

use std::fs;
use std::path::{Path, PathBuf};
use std::sync::{Arc, RwLock};
use std::time::Duration;

use av_core::{
    CacheStats, DEFAULT_CACHE_CAPACITY, ScanConfig, ScanEngine, Verdict, VerdictCache, YaraEngine,
};
use av_monitor::{
    AccessDecision, FanotifyMode, MonitorEvent, MonitorEventKind, MonitorPreference,
    PermissionCallback, WatchConfig, select_monitor,
};
use av_quarantine::QuarantineManager;
use serde::{Deserialize, Serialize};
use tokio::sync::{mpsc, watch};
use tracing::{error, info, warn};

pub use error::{DaemonError, DaemonResult};

/// Runtime configuration for [`DaemonService`], loadable from `aegis.toml` or CLI flags.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(default)]
pub struct DaemonConfig {
    /// Directory containing `.yar`/`.yara` YARA-X rules.
    pub rules_dir: PathBuf,
    /// Directory hosting the encrypted quarantine vault and SQLite WAL catalog.
    pub quarantine_dir: PathBuf,
    /// Paths monitored for file creations, modifications, or `FAN_OPEN_PERM` access.
    pub watch_paths: Vec<PathBuf>,
    /// Additional directory prefixes excluded from scanning (quarantine vault is always excluded).
    pub exclude_paths: Vec<PathBuf>,
    /// Preferred filesystem monitoring backend (`auto`, `fanotify`, or `polling`).
    pub monitor_backend: MonitorPreference,
    /// Linux `fanotify` operating mode (`observe` or preventive `enforce`).
    pub fanotify_mode: FanotifyMode,
    /// Polling cadence in milliseconds when using the portable polling monitor backend.
    pub poll_interval_ms: u64,
    /// When `true`, files classified as [`Verdict::Malicious`] are automatically isolated.
    pub auto_quarantine: bool,
    /// Bounded `tokio::sync::mpsc` event queue capacity providing backpressure.
    pub queue_capacity: usize,
    /// Maximum single file size in bytes forwarded to deep scanning.
    pub max_file_size: u64,
    /// Maximum number of file verdicts cached in the in-memory LRU [`VerdictCache`].
    pub verdict_cache_capacity: usize,
}

impl Default for DaemonConfig {
    fn default() -> Self {
        Self {
            rules_dir: PathBuf::from("rules"),
            quarantine_dir: PathBuf::from("quarantine"),
            watch_paths: Vec::new(),
            exclude_paths: Vec::new(),
            monitor_backend: MonitorPreference::Auto,
            fanotify_mode: FanotifyMode::Observe,
            poll_interval_ms: 500,
            auto_quarantine: false,
            queue_capacity: 256,
            max_file_size: av_core::pipeline::DEFAULT_MAX_FILE_SIZE,
            verdict_cache_capacity: DEFAULT_CACHE_CAPACITY,
        }
    }
}

impl DaemonConfig {
    /// Loads and validates a [`DaemonConfig`] from a TOML configuration file (e.g., `aegis.toml`).
    ///
    /// Complexity: $O(|file|)$ time and space.
    pub fn from_toml_file(path: &Path) -> DaemonResult<Self> {
        let raw = fs::read_to_string(path)?;
        let config: Self = toml::from_str(&raw).map_err(|err| {
            DaemonError::InvalidConfig(format!("failed parsing '{}': {err}", path.display()))
        })?;
        config.validate()?;
        Ok(config)
    }

    /// Validates queue capacity, cache capacity, polling cadence, and watch paths.
    ///
    /// Complexity: $O(1)$ time and space.
    pub fn validate(&self) -> DaemonResult<()> {
        if self.queue_capacity == 0 {
            return Err(DaemonError::InvalidConfig(
                "queue_capacity must be strictly positive".to_string(),
            ));
        }
        if self.poll_interval_ms == 0 {
            return Err(DaemonError::InvalidConfig(
                "poll_interval_ms must be strictly positive".to_string(),
            ));
        }
        if self.verdict_cache_capacity == 0 {
            return Err(DaemonError::InvalidConfig(
                "verdict_cache_capacity must be strictly positive".to_string(),
            ));
        }
        if self.watch_paths.is_empty() {
            return Err(DaemonError::InvalidConfig(
                "at least one watch path must be specified".to_string(),
            ));
        }
        Ok(())
    }
}

/// Remediation action taken by the daemon after scanning an observed filesystem event.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "action", rename_all = "snake_case")]
pub enum DaemonAction {
    /// File was clean; no remediation required.
    Clean,
    /// Threat or suspicious artifact was logged to telemetry without isolation.
    AlertOnly,
    /// File open was actively blocked by Linux `fanotify` (`FAN_DENY`).
    BlockedAccess,
    /// Malicious file was encrypted and isolated into the quarantine vault.
    Quarantined {
        /// UUID assigned in the SQLite quarantine catalog.
        quarantine_id: String,
    },
}

/// Structured audit summary emitted for each scanned filesystem event.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ProcessedEvent {
    /// Filesystem path scanned.
    pub path: PathBuf,
    /// Layer 4 verdict emitted by `av-core`.
    pub verdict: Verdict,
    /// Aggregated heuristic score (`0..=100`).
    pub score: u32,
    /// Primary signature or heuristic label.
    pub threat_name: String,
    /// Remediation action executed by the daemon.
    pub action: DaemonAction,
}

/// Background scanning daemon coordinating monitoring (`fanotify`/`polling`), LRU verdict
/// caching, incremental rule reloads (`SIGHUP`), telemetry persistence, and optional
/// auto-quarantine.
pub struct DaemonService {
    config: DaemonConfig,
    engine: Arc<RwLock<ScanEngine>>,
    cache: Arc<VerdictCache>,
    quarantine: Arc<QuarantineManager>,
}

impl DaemonService {
    /// Initializes [`DaemonService`], compiling YARA-X rules from `config.rules_dir`,
    /// creating the LRU [`VerdictCache`], opening the SQLite WAL quarantine vault, and
    /// wiring Layer 1 hash reputation lookup.
    ///
    /// Complexity: $O(R)$ where $R$ is the total size of YARA-X rules compiled.
    pub fn new(config: DaemonConfig) -> DaemonResult<Self> {
        config.validate()?;
        let quarantine = Arc::new(QuarantineManager::open(&config.quarantine_dir)?);
        let cache = Arc::new(VerdictCache::new(config.verdict_cache_capacity));
        let engine = build_engine(&config, &quarantine, &cache)?;

        info!(
            rules_dir = %config.rules_dir.display(),
            rules_loaded = engine.yara_rule_count(),
            quarantine_dir = %config.quarantine_dir.display(),
            monitor_backend = ?config.monitor_backend,
            fanotify_mode = ?config.fanotify_mode,
            auto_quarantine = config.auto_quarantine,
            cache_capacity = config.verdict_cache_capacity,
            "Aegis daemon service initialized"
        );

        Ok(Self {
            config,
            engine: Arc::new(RwLock::new(engine)),
            cache,
            quarantine,
        })
    }

    /// Incrementally reloads YARA-X rules from disk, atomically swaps the active
    /// [`ScanEngine`], and invalidates [`VerdictCache`] so stale verdicts are re-scanned.
    ///
    /// Returns the number of compiled rules active after the reload.
    ///
    /// Complexity: $O(R)$ rule compilation time; lock held only for $O(1)$ pointer swap.
    pub fn reload_rules(&self) -> DaemonResult<usize> {
        let updated = build_engine(&self.config, &self.quarantine, &self.cache)?;
        let count = updated.yara_rule_count();
        let mut guard = self
            .engine
            .write()
            .map_err(|_| DaemonError::TaskJoin("engine RwLock poisoned".to_string()))?;
        *guard = updated;
        let generation = self.cache.invalidate_all();
        info!(
            rules_loaded = count,
            cache_generation = generation,
            "reloaded YARA-X rules and invalidated verdict cache"
        );
        Ok(count)
    }

    /// Returns a shared handle to the daemon's [`QuarantineManager`].
    ///
    /// Complexity: $O(1)$ time and space.
    pub fn quarantine(&self) -> Arc<QuarantineManager> {
        Arc::clone(&self.quarantine)
    }

    /// Returns a point-in-time snapshot of the daemon's LRU [`CacheStats`].
    ///
    /// Complexity: $O(1)$ time and space.
    pub fn cache_stats(&self) -> CacheStats {
        self.cache.stats()
    }

    /// Runs the asynchronous monitor and bounded scan queue loop until `shutdown` signals `true`.
    ///
    /// When `observer` is `Some(tx)`, every [`ProcessedEvent`] is also forwarded to `tx`
    /// for telemetry subscribers or integration tests.
    ///
    /// Complexity: $O(1)$ per queued event dispatch plus per-file scanning cost on blocking workers.
    pub async fn run(
        &self,
        mut shutdown: watch::Receiver<bool>,
        observer: Option<mpsc::Sender<ProcessedEvent>>,
    ) -> DaemonResult<()> {
        let mut exclude_prefixes = self.config.exclude_paths.clone();
        exclude_prefixes.push(self.config.quarantine_dir.clone());

        let watch_cfg = WatchConfig {
            roots: self.config.watch_paths.clone(),
            exclude_prefixes,
            poll_interval: Duration::from_millis(self.config.poll_interval_ms),
            recursive: true,
        };

        let decider: Option<PermissionCallback> = if self.config.fanotify_mode
            == FanotifyMode::Enforce
        {
            let engine_ref = Arc::clone(&self.engine);
            Some(Arc::new(move |path: &Path| {
                let snapshot = match engine_ref.read() {
                    Ok(guard) => guard.clone(),
                    Err(_) => return AccessDecision::Allow,
                };
                match snapshot.scan_file(path) {
                    Ok(report) if report.verdict == Verdict::Malicious => {
                        warn!(
                            path = %path.display(),
                            score = report.score,
                            threat = %report.primary_threat_name(),
                            "fanotify enforce mode denying malicious file open"
                        );
                        AccessDecision::Deny
                    }
                    Ok(_) => AccessDecision::Allow,
                    Err(err) => {
                        warn!(
                            path = %path.display(),
                            error = %err,
                            "fanotify enforce scan failed; allowing fail-open to avoid system lockup"
                        );
                        AccessDecision::Allow
                    }
                }
            }))
        } else {
            None
        };

        let monitor = select_monitor(
            watch_cfg,
            self.config.monitor_backend,
            self.config.fanotify_mode,
            decider,
        )?;
        let active_backend = monitor.backend_kind();
        let (event_tx, mut event_rx) = mpsc::channel::<MonitorEvent>(self.config.queue_capacity);
        let monitor_handle = monitor.start(event_tx, shutdown.clone());

        info!(
            backend = ?active_backend,
            watch_count = self.config.watch_paths.len(),
            queue_capacity = self.config.queue_capacity,
            "daemon event loop started"
        );

        loop {
            tokio::select! {
                changed = shutdown.changed() => {
                    if changed.is_err() || *shutdown.borrow() {
                        info!("daemon received shutdown signal");
                        break;
                    }
                }
                maybe_event = event_rx.recv() => {
                    let Some(event) = maybe_event else {
                        break;
                    };
                    if matches!(event.kind, MonitorEventKind::Removed) {
                        continue;
                    }
                    match self.process_event(event).await {
                        Ok(Some(processed)) => {
                            if let Some(ref obs) = observer {
                                let _ = obs.send(processed).await;
                            }
                        }
                        Ok(None) => {}
                        Err(err) => {
                            warn!(error = %err, "failed processing filesystem event");
                        }
                    }
                }
            }
        }

        match monitor_handle.await {
            Ok(Ok(())) => {}
            Ok(Err(err)) => warn!(error = %err, "monitor exited with warning"),
            Err(join_err) => error!(error = %join_err, "monitor task join error"),
        }

        Ok(())
    }

    /// Scans a single observed file on a blocking worker thread, logs SQLite telemetry,
    /// and isolates malicious files if `auto_quarantine` is enabled.
    async fn process_event(&self, event: MonitorEvent) -> DaemonResult<Option<ProcessedEvent>> {
        if !event.path.exists() {
            return Ok(None);
        }

        let engine_snapshot = {
            let guard = self
                .engine
                .read()
                .map_err(|_| DaemonError::TaskJoin("engine RwLock poisoned".to_string()))?;
            guard.clone()
        };
        let quarantine = Arc::clone(&self.quarantine);
        let auto_quarantine = self.config.auto_quarantine;
        let was_denied = event.decision == Some(AccessDecision::Deny);
        let path = event.path;

        let processed = tokio::task::spawn_blocking(move || -> DaemonResult<ProcessedEvent> {
            let report = engine_snapshot.scan_file(&path)?;
            if let Err(err) = quarantine.record_telemetry(&report) {
                warn!(path = %path.display(), error = %err, "failed recording scan telemetry");
            }

            let threat_name = report.primary_threat_name();
            let action = match report.verdict {
                Verdict::Clean => DaemonAction::Clean,
                Verdict::Suspicious => DaemonAction::AlertOnly,
                Verdict::Malicious if auto_quarantine => {
                    let record = quarantine.quarantine_file(&path, Some(&report), None)?;
                    DaemonAction::Quarantined {
                        quarantine_id: record.id,
                    }
                }
                Verdict::Malicious if was_denied => DaemonAction::BlockedAccess,
                Verdict::Malicious => DaemonAction::AlertOnly,
            };

            Ok(ProcessedEvent {
                path,
                verdict: report.verdict,
                score: report.score,
                threat_name,
                action,
            })
        })
        .await
        .map_err(|err| DaemonError::TaskJoin(err.to_string()))??;

        info!(
            path = %processed.path.display(),
            verdict = %processed.verdict,
            score = processed.score,
            threat = %processed.threat_name,
            action = ?processed.action,
            "daemon processed filesystem event"
        );

        Ok(Some(processed))
    }
}

fn build_engine(
    config: &DaemonConfig,
    quarantine: &QuarantineManager,
    cache: &Arc<VerdictCache>,
) -> DaemonResult<ScanEngine> {
    let yara = if config.rules_dir.exists() {
        YaraEngine::from_directory(&config.rules_dir)?
    } else {
        YaraEngine::empty()
    };

    let scan_cfg = ScanConfig {
        max_file_size: config.max_file_size,
        ..ScanConfig::default()
    };
    let reputation = quarantine.reputation_store()?;
    let rep_for_hashes = Arc::clone(&reputation);
    let engine = ScanEngine::new(yara, scan_cfg)?
        .with_reputation(rep_for_hashes)
        .with_trusted_signers(reputation)
        .with_verdict_cache(Arc::clone(cache));
    Ok(engine)
}

#[cfg(test)]
mod tests {
    use super::*;

    const EICAR_RULE: &str = r#"
        rule EICAR_Daemon_Test {
            meta:
                severity = "critical"
                family = "test"
            strings:
                $eicar = "X5O!P%@AP[4\\PZX54(P^)7CC)7}$EICAR-STANDARD-ANTIVIRUS-TEST-FILE!$H+H*"
            condition:
                $eicar
        }
    "#;

    const EICAR_BYTES: &[u8] =
        b"X5O!P%@AP[4\\PZX54(P^)7CC)7}$EICAR-STANDARD-ANTIVIRUS-TEST-FILE!$H+H*";

    #[tokio::test]
    async fn daemon_detects_and_auto_quarantines_eicar_in_real_time()
    -> Result<(), Box<dyn std::error::Error>> {
        let work = tempfile::tempdir()?;
        let rules_dir = work.path().join("rules");
        let watch_dir = work.path().join("watched");
        let vault_dir = work.path().join("quarantine");
        fs::create_dir_all(&rules_dir)?;
        fs::create_dir_all(&watch_dir)?;
        fs::write(rules_dir.join("eicar.yar"), EICAR_RULE)?;

        let config = DaemonConfig {
            rules_dir,
            quarantine_dir: vault_dir.clone(),
            watch_paths: vec![watch_dir.clone()],
            exclude_paths: Vec::new(),
            monitor_backend: MonitorPreference::Polling,
            fanotify_mode: FanotifyMode::Observe,
            poll_interval_ms: 25,
            auto_quarantine: true,
            queue_capacity: 64,
            max_file_size: av_core::pipeline::DEFAULT_MAX_FILE_SIZE,
            verdict_cache_capacity: 128,
        };

        let service = Arc::new(DaemonService::new(config)?);
        assert_eq!(service.reload_rules()?, 1);
        assert_eq!(service.cache_stats().generation, 2);

        let (shutdown_tx, shutdown_rx) = watch::channel(false);
        let (obs_tx, mut obs_rx) = mpsc::channel(16);

        let runner = Arc::clone(&service);
        let handle = tokio::spawn(async move { runner.run(shutdown_rx, Some(obs_tx)).await });

        tokio::time::sleep(Duration::from_millis(50)).await;

        let threat_path = watch_dir.join("drop_eicar.com");
        fs::write(&threat_path, EICAR_BYTES)?;

        let processed = tokio::time::timeout(Duration::from_secs(5), obs_rx.recv())
            .await?
            .ok_or("expected daemon processed event")?;

        assert_eq!(processed.verdict, Verdict::Malicious);
        assert!(matches!(processed.action, DaemonAction::Quarantined { .. }));
        assert!(!threat_path.exists());
        assert_eq!(service.quarantine().list(false)?.len(), 1);
        assert!(!service.quarantine().recent_telemetry(5)?.is_empty());

        let _ = shutdown_tx.send(true);
        handle.await??;
        Ok(())
    }

    #[test]
    fn loads_daemon_config_from_toml() -> Result<(), Box<dyn std::error::Error>> {
        let dir = tempfile::tempdir()?;
        let cfg_path = dir.path().join("aegis.toml");
        fs::write(
            &cfg_path,
            r#"
rules_dir = "/etc/aegis/rules"
quarantine_dir = "/var/lib/aegis/quarantine"
watch_paths = ["/tmp"]
exclude_paths = ["/tmp/ignore"]
monitor_backend = "auto"
fanotify_mode = "enforce"
poll_interval_ms = 250
auto_quarantine = true
queue_capacity = 512
verdict_cache_capacity = 8192
"#,
        )?;

        let cfg = DaemonConfig::from_toml_file(&cfg_path)?;
        assert_eq!(cfg.monitor_backend, MonitorPreference::Auto);
        assert_eq!(cfg.fanotify_mode, FanotifyMode::Enforce);
        assert_eq!(cfg.verdict_cache_capacity, 8192);
        assert!(cfg.auto_quarantine);
        Ok(())
    }
}
