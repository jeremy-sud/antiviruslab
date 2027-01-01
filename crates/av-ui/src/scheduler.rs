//! Lightweight automatic scheduled scanning for `av-ui`.
//!
//! Runs a low-overhead background timer checking once per minute whether the next
//! scheduled scan (`hourly`, `daily`, or `weekly`) is due, scanning watched folders
//! accelerated by [`av_core::VerdictCache`] and isolating threats automatically when
//! `auto_quarantine` is enabled.

use std::fs;
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use av_core::Verdict;
use chrono::{DateTime, Days, NaiveTime, TimeZone, Utc};
use serde::{Deserialize, Serialize};
use tokio::sync::watch;
use tokio::task::JoinHandle;
use tracing::{debug, info, warn};

use crate::error::{UiError, UiResult};
use crate::protection::discover_default_watch_dirs;
use crate::state::UiState;

/// Filename persisted inside `quarantine_dir` storing user schedule preferences.
const SCHEDULE_FILE_NAME: &str = "schedule.json";

/// Human-friendly frequency options for automatic scheduled scans.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum ScheduleFrequency {
    /// Automatic scheduled scans disabled (real-time protection remains independent).
    Off,
    /// Run a lightweight sweep every hour.
    Hourly,
    /// Run a lightweight sweep once per day at `hour_utc`.
    #[default]
    Daily,
    /// Run a lightweight sweep once per week at `hour_utc`.
    Weekly,
}

/// Persisted user configuration for automatic scheduled scans.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ScheduleConfig {
    /// Whether periodic scheduled scans are enabled.
    pub enabled: bool,
    /// Cadence (`off`, `hourly`, `daily`, `weekly`).
    pub frequency: ScheduleFrequency,
    /// Target UTC hour (`0..=23`) for `daily` and `weekly` schedules.
    pub hour_utc: u8,
}

impl Default for ScheduleConfig {
    fn default() -> Self {
        Self {
            enabled: true,
            frequency: ScheduleFrequency::Daily,
            hour_utc: 3,
        }
    }
}

impl ScheduleConfig {
    /// Validates `hour_utc` bounds (`0..=23`).
    ///
    /// Complexity: $O(1)$ time and space.
    pub fn validate(&self) -> UiResult<()> {
        if self.hour_utc > 23 {
            return Err(UiError::InvalidConfig(format!(
                "la hora programada ({}) debe estar entre 0 y 23",
                self.hour_utc
            )));
        }
        Ok(())
    }
}

/// Live observable state of the automatic scan scheduler.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ScheduleStatus {
    /// Whether scheduled scans are currently enabled.
    pub enabled: bool,
    /// Active cadence (`off`, `hourly`, `daily`, `weekly`).
    pub frequency: ScheduleFrequency,
    /// Target UTC hour (`0..=23`).
    pub hour_utc: u8,
    /// RFC 3339 UTC timestamp of the last completed scheduled scan.
    pub last_run_at: Option<String>,
    /// RFC 3339 UTC timestamp of the next scheduled scan (`None` when disabled).
    pub next_run_at: Option<String>,
    /// Plain-Spanish summary of the most recent scheduled sweep.
    pub last_summary: Option<String>,
    /// Cumulative number of scheduled scans completed since startup.
    pub runs_completed: u64,
}

/// Summary returned after executing a scheduled sweep (triggered automatically or on demand).
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ScheduledSweepSummary {
    /// RFC 3339 UTC timestamp when the sweep finished.
    pub finished_at: String,
    /// Directories scanned.
    pub scanned_dirs: Vec<String>,
    /// Total files inspected.
    pub files_scanned: usize,
    /// Malicious files detected.
    pub malicious_count: usize,
    /// Malicious files automatically quarantined.
    pub quarantined_count: usize,
    /// Wall-clock duration in milliseconds.
    pub duration_ms: u64,
    /// Friendly Spanish status message.
    pub message: String,
}

struct SchedulerInner {
    config: ScheduleConfig,
    config_path: PathBuf,
    last_run_at: Option<DateTime<Utc>>,
    next_run_at: Option<DateTime<Utc>>,
    last_summary: Option<String>,
    runs_completed: u64,
}

/// Manages periodic automatic scans without heavy CPU or RAM usage.
pub struct ScanScheduler {
    inner: Mutex<SchedulerInner>,
}

impl ScanScheduler {
    /// Creates a [`ScanScheduler`], loading saved preferences from `<quarantine_dir>/schedule.json`
    /// if present or initializing with the default daily schedule (`03:00 UTC`).
    ///
    /// Complexity: $O(1)$ small JSON file read.
    pub fn new(quarantine_dir: &Path) -> Self {
        let config_path = quarantine_dir.join(SCHEDULE_FILE_NAME);
        let config = fs::read_to_string(&config_path)
            .ok()
            .and_then(|raw| serde_json::from_str::<ScheduleConfig>(&raw).ok())
            .filter(|cfg| cfg.validate().is_ok())
            .unwrap_or_default();

        let next_run_at = compute_next_run(Utc::now(), &config);
        Self {
            inner: Mutex::new(SchedulerInner {
                config,
                config_path,
                last_run_at: None,
                next_run_at,
                last_summary: None,
                runs_completed: 0,
            }),
        }
    }

    /// Returns a snapshot of the current [`ScheduleStatus`].
    ///
    /// Complexity: $O(1)$ time and space.
    pub fn status(&self) -> UiResult<ScheduleStatus> {
        let guard = self.inner.lock().map_err(|_| UiError::LockPoisoned)?;
        Ok(snapshot_schedule(&guard))
    }

    /// Updates schedule preferences, persists `schedule.json`, and recalculates `next_run_at`.
    ///
    /// Complexity: $O(1)$ time and small JSON write.
    pub fn update(
        &self,
        enabled: Option<bool>,
        frequency: Option<ScheduleFrequency>,
        hour_utc: Option<u8>,
    ) -> UiResult<ScheduleStatus> {
        let mut guard = self.inner.lock().map_err(|_| UiError::LockPoisoned)?;
        let mut updated = guard.config.clone();
        if let Some(en) = enabled {
            updated.enabled = en;
        }
        if let Some(freq) = frequency {
            updated.frequency = freq;
            if freq == ScheduleFrequency::Off {
                updated.enabled = false;
            }
        }
        if let Some(h) = hour_utc {
            updated.hour_utc = h;
        }
        updated.validate()?;

        if let Some(parent) = guard.config_path.parent() {
            let _ = fs::create_dir_all(parent);
        }
        if let Ok(json) = serde_json::to_string_pretty(&updated)
            && let Err(err) = fs::write(&guard.config_path, json)
        {
            warn!(
                path = %guard.config_path.display(),
                error = %err,
                "failed persisting UI schedule configuration"
            );
        }

        guard.config = updated;
        guard.next_run_at = compute_next_run(Utc::now(), &guard.config);
        Ok(snapshot_schedule(&guard))
    }

    /// Spawns the lightweight background scheduler task (checks once per 60 seconds).
    ///
    /// Complexity: $O(1)$ idle overhead until a scheduled sweep becomes due.
    pub fn spawn_background(
        &self,
        state: Arc<UiState>,
        mut shutdown: watch::Receiver<bool>,
    ) -> JoinHandle<()> {
        tokio::spawn(async move {
            let mut ticker = tokio::time::interval(Duration::from_secs(10));
            ticker.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
            ticker.tick().await;

            loop {
                tokio::select! {
                    changed = shutdown.changed() => {
                        if changed.is_err() || *shutdown.borrow() {
                            debug!("Aegis UI scheduled scan task stopping");
                            break;
                        }
                    }
                    _ = ticker.tick() => {
                        let _ = state.protection().check_auto_resume(&state);
                        if state.preferences().should_defer_scheduled_scans() {
                            continue;
                        }
                        let is_due = state.scheduler().is_due(Utc::now());
                        if is_due {
                            let st = Arc::clone(&state);
                            let _ = tokio::task::spawn_blocking(move || {
                                if let Err(err) = st.scheduler().execute_sweep_blocking(&st) {
                                    warn!(error = %err, "scheduled automatic sweep failed");
                                }
                            })
                            .await;
                        }
                    }
                }
            }
        })
    }

    /// Executes a scheduled sweep synchronously on a blocking thread and records its outcome.
    ///
    /// Complexity: $O(\frac{1}{P}\sum |file_i|)$ accelerated by [`av_core::VerdictCache`].
    pub fn execute_sweep_blocking(&self, state: &UiState) -> UiResult<ScheduledSweepSummary> {
        let started = Instant::now();
        let engine = state.engine_snapshot()?;
        let quarantine = state.quarantine();
        let auto_q = state.protection().auto_quarantine_enabled().unwrap_or(true);

        let mut dirs = state.protection().watched_dirs()?;
        if dirs.is_empty() {
            dirs = discover_default_watch_dirs();
        }
        dirs.retain(|d| d.exists());

        let mut files_scanned = 0usize;
        let mut malicious_count = 0usize;
        let mut quarantined_count = 0usize;
        let mut scanned_dirs = Vec::new();

        for dir in &dirs {
            scanned_dirs.push(dir.display().to_string());
            let Ok(summary) = engine.scan_directory(dir) else {
                continue;
            };
            files_scanned += summary.files_scanned;
            malicious_count += summary.malicious_count;

            for report in &summary.reports {
                let _ = quarantine.record_telemetry(report);
                if auto_q && report.verdict == Verdict::Malicious {
                    let p = Path::new(&report.target);
                    if p.exists() && quarantine.quarantine_file(p, Some(report), None).is_ok() {
                        quarantined_count += 1;
                    }
                }
            }
        }

        let duration_ms = u64::try_from(started.elapsed().as_millis()).unwrap_or(u64::MAX);
        let now = Utc::now();
        let message = if malicious_count > 0 {
            format!(
                "Análisis programado: {malicious_count} amenaza(s) detectada(s), {quarantined_count} aislada(s)"
            )
        } else if files_scanned == 0 {
            "Análisis programado completado: sin archivos nuevos".to_string()
        } else {
            format!("Análisis programado completado: {files_scanned} archivo(s) limpios")
        };

        state
            .protection()
            .note_scan_completed(Some(message.clone()));

        if let Ok(mut guard) = self.inner.lock() {
            guard.last_run_at = Some(now);
            guard.next_run_at = compute_next_run(now, &guard.config);
            guard.last_summary = Some(message.clone());
            guard.runs_completed = guard.runs_completed.saturating_add(1);
        }

        info!(
            files_scanned,
            malicious_count, quarantined_count, duration_ms, "completed scheduled automatic scan"
        );

        Ok(ScheduledSweepSummary {
            finished_at: now.to_rfc3339(),
            scanned_dirs,
            files_scanned,
            malicious_count,
            quarantined_count,
            duration_ms,
            message,
        })
    }

    fn is_due(&self, now: DateTime<Utc>) -> bool {
        let Ok(guard) = self.inner.lock() else {
            return false;
        };
        if !guard.config.enabled || guard.config.frequency == ScheduleFrequency::Off {
            return false;
        }
        guard.next_run_at.is_some_and(|next| now >= next)
    }
}

/// Computes the next UTC execution timestamp for `cfg` strictly after `now`.
///
/// Complexity: $O(1)$ time and space.
pub fn compute_next_run(now: DateTime<Utc>, cfg: &ScheduleConfig) -> Option<DateTime<Utc>> {
    if !cfg.enabled || cfg.frequency == ScheduleFrequency::Off {
        return None;
    }
    match cfg.frequency {
        ScheduleFrequency::Off => None,
        ScheduleFrequency::Hourly => Some(now + chrono::Duration::hours(1)),
        ScheduleFrequency::Daily => {
            let target_time = NaiveTime::from_hms_opt(u32::from(cfg.hour_utc.min(23)), 0, 0)?;
            let today_dt = now.date_naive().and_time(target_time);
            let today_utc = Utc.from_utc_datetime(&today_dt);
            if today_utc > now {
                Some(today_utc)
            } else {
                let tomorrow = now.date_naive().checked_add_days(Days::new(1))?;
                Some(Utc.from_utc_datetime(&tomorrow.and_time(target_time)))
            }
        }
        ScheduleFrequency::Weekly => {
            let target_time = NaiveTime::from_hms_opt(u32::from(cfg.hour_utc.min(23)), 0, 0)?;
            let next_week = now.date_naive().checked_add_days(Days::new(7))?;
            Some(Utc.from_utc_datetime(&next_week.and_time(target_time)))
        }
    }
}

fn snapshot_schedule(guard: &SchedulerInner) -> ScheduleStatus {
    ScheduleStatus {
        enabled: guard.config.enabled,
        frequency: guard.config.frequency,
        hour_utc: guard.config.hour_utc,
        last_run_at: guard.last_run_at.map(|t| t.to_rfc3339()),
        next_run_at: guard.next_run_at.map(|t| t.to_rfc3339()),
        last_summary: guard.last_summary.clone(),
        runs_completed: guard.runs_completed,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn compute_next_run_handles_all_frequencies_and_persists_settings()
    -> Result<(), Box<dyn std::error::Error>> {
        let now = Utc
            .with_ymd_and_hms(2026, 12, 31, 10, 30, 0)
            .single()
            .ok_or("bad date")?;

        let off = ScheduleConfig {
            enabled: false,
            frequency: ScheduleFrequency::Daily,
            hour_utc: 3,
        };
        assert!(compute_next_run(now, &off).is_none());

        let hourly = ScheduleConfig {
            enabled: true,
            frequency: ScheduleFrequency::Hourly,
            hour_utc: 3,
        };
        assert_eq!(
            compute_next_run(now, &hourly),
            Some(now + chrono::Duration::hours(1))
        );

        let daily_past_today = ScheduleConfig {
            enabled: true,
            frequency: ScheduleFrequency::Daily,
            hour_utc: 3,
        };
        let next_daily = compute_next_run(now, &daily_past_today).ok_or("missing daily")?;
        assert!(next_daily > now);
        assert_eq!(next_daily.date_naive().to_string(), "2027-01-01");

        let weekly = ScheduleConfig {
            enabled: true,
            frequency: ScheduleFrequency::Weekly,
            hour_utc: 4,
        };
        let next_weekly = compute_next_run(now, &weekly).ok_or("missing weekly")?;
        assert_eq!(next_weekly.date_naive().to_string(), "2027-01-07");

        // Persistence round-trip
        let tmp = tempfile::tempdir()?;
        let sched = ScanScheduler::new(tmp.path());
        let updated = sched.update(Some(true), Some(ScheduleFrequency::Weekly), Some(6))?;
        assert_eq!(updated.frequency, ScheduleFrequency::Weekly);
        assert_eq!(updated.hour_utc, 6);

        let reloaded = ScanScheduler::new(tmp.path());
        let reloaded_status = reloaded.status()?;
        assert_eq!(reloaded_status.frequency, ScheduleFrequency::Weekly);
        assert_eq!(reloaded_status.hour_utc, 6);
        Ok(())
    }
}
