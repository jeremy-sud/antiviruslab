//! Intelligent protection modes, power-state detection, and persistent UI preferences (`v1.2.0`).
//!
//! Provides 1-click user-friendly profiles (`balanced`, `gaming`, `strict`, `battery_saver`)
//! that dynamically tune file-size bounds, heuristic sensitivity, watcher polling cadence,
//! notification suppression, and scheduled-scan deferral while persisting theme (`system`/`dark`/`light`),
//! language (`es`/`en`), autostart, and onboarding preferences in `<quarantine_dir>/ui_prefs.json`.

use std::fs;
use std::path::{Path, PathBuf};
use std::sync::Mutex;

use serde::{Deserialize, Serialize};
use tracing::warn;

use crate::error::{UiError, UiResult};

const PREFS_FILE_NAME: &str = "ui_prefs.json";

/// User-selectable 1-click protection profile.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ProtectionMode {
    /// Everyday balance: low RAM (`32 MiB`), real-time protection, daily scheduled scans.
    #[default]
    Balanced,
    /// Gaming / Do-Not-Disturb: suppresses popups, defers heavy sweeps, lowers I/O polling.
    Gaming,
    /// Maximum security: larger scan ceiling (`100 MiB`), tighter heuristic thresholds, faster polling.
    Strict,
    /// Laptop battery saver: ultra-light polling, defers scheduled scans while unplugged.
    BatterySaver,
}

/// Effective engine and UX parameters derived from a [`ProtectionMode`].
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub struct ModeProfile {
    /// Maximum single file size scanned in bytes.
    pub max_file_size_bytes: u64,
    /// Polling fallback cadence in milliseconds when `fanotify` is not active.
    pub poll_interval_ms: u64,
    /// Layer 4 heuristic threshold for `Suspicious`.
    pub suspicious_threshold: u32,
    /// Layer 4 heuristic threshold for `Malicious`.
    pub malicious_threshold: u32,
    /// Whether desktop popup notifications should be suppressed in this mode.
    pub suppress_notifications: bool,
    /// Whether scheduled background sweeps should be deferred while this mode is active.
    pub defer_scheduled_scans: bool,
}

impl ProtectionMode {
    /// Resolves the concrete [`ModeProfile`] tuning parameters for this protection mode.
    ///
    /// Complexity: $O(1)$ time and space.
    pub const fn profile(self) -> ModeProfile {
        match self {
            Self::Balanced => ModeProfile {
                max_file_size_bytes: 32 * 1024 * 1024,
                poll_interval_ms: 2500,
                suspicious_threshold: 30,
                malicious_threshold: 70,
                suppress_notifications: false,
                defer_scheduled_scans: false,
            },
            Self::Gaming => ModeProfile {
                max_file_size_bytes: 16 * 1024 * 1024,
                poll_interval_ms: 8000,
                suspicious_threshold: 30,
                malicious_threshold: 70,
                suppress_notifications: true,
                defer_scheduled_scans: true,
            },
            Self::Strict => ModeProfile {
                max_file_size_bytes: 100 * 1024 * 1024,
                poll_interval_ms: 1000,
                suspicious_threshold: 20,
                malicious_threshold: 55,
                suppress_notifications: false,
                defer_scheduled_scans: false,
            },
            Self::BatterySaver => ModeProfile {
                max_file_size_bytes: 16 * 1024 * 1024,
                poll_interval_ms: 10_000,
                suspicious_threshold: 30,
                malicious_threshold: 70,
                suppress_notifications: false,
                defer_scheduled_scans: true,
            },
        }
    }
}

/// Visual color theme preference for the local web interface.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum UiTheme {
    /// Follow browser / OS light-or-dark preference.
    #[default]
    System,
    /// Calm dark slate palette.
    Dark,
    /// Crisp high-contrast light palette.
    Light,
}

/// Display language preference for the local web interface.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum UiLanguage {
    /// Spanish (`es`, default).
    #[default]
    Es,
    /// English (`en`).
    En,
}

/// Persisted user preferences for `av-ui`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default)]
pub struct UiPreferences {
    /// Active 1-click protection profile.
    pub mode: ProtectionMode,
    /// Color theme (`system`, `dark`, `light`).
    pub theme: UiTheme,
    /// Display language (`es`, `en`).
    pub language: UiLanguage,
    /// Show native desktop notifications when a threat is isolated.
    pub desktop_notifications: bool,
    /// Launch Aegis automatically when signing into the desktop session.
    pub autostart_enabled: bool,
    /// Whether the 30-second first-run welcome banner has been completed/dismissed.
    pub onboarding_completed: bool,
}

impl Default for UiPreferences {
    fn default() -> Self {
        Self {
            mode: ProtectionMode::Balanced,
            theme: UiTheme::System,
            language: UiLanguage::Es,
            desktop_notifications: true,
            autostart_enabled: false,
            onboarding_completed: false,
        }
    }
}

/// Host battery / AC power state reported to the UI for battery-aware operation.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct PowerStatus {
    /// `Some(true)` if discharging on battery, `Some(false)` on AC power, `None` if desktop/unknown.
    pub on_battery: Option<bool>,
    /// Battery charge percentage (`0..=100`) when available.
    pub battery_percent: Option<u8>,
}

/// Detects host battery status safely without `unsafe` code or external crates.
///
/// Complexity: $O(1)$ tiny sysfs virtual file reads on Linux.
pub fn detect_power_status() -> PowerStatus {
    #[cfg(target_os = "linux")]
    {
        detect_linux_power_supply(Path::new("/sys/class/power_supply"))
    }
    #[cfg(not(target_os = "linux"))]
    {
        PowerStatus::default()
    }
}

/// Inspects a Linux `/sys/class/power_supply` directory tree for battery status and capacity.
///
/// Complexity: $O(K)$ where $K$ is the small number of power supply entries (typically 1–3).
pub fn detect_linux_power_supply(sysfs_dir: &Path) -> PowerStatus {
    let Ok(entries) = fs::read_dir(sysfs_dir) else {
        return PowerStatus::default();
    };
    let mut found_battery = false;
    let mut discharging = false;
    let mut capacity: Option<u8> = None;

    for entry in entries.flatten() {
        let path = entry.path();
        let kind = fs::read_to_string(path.join("type")).unwrap_or_default();
        if !kind.trim().eq_ignore_ascii_case("Battery") {
            continue;
        }
        found_battery = true;
        let status = fs::read_to_string(path.join("status")).unwrap_or_default();
        if status.trim().eq_ignore_ascii_case("Discharging") {
            discharging = true;
        }
        if capacity.is_none()
            && let Ok(cap_raw) = fs::read_to_string(path.join("capacity"))
            && let Ok(pct) = cap_raw.trim().parse::<u8>()
        {
            capacity = Some(pct.min(100));
        }
    }

    PowerStatus {
        on_battery: found_battery.then_some(discharging),
        battery_percent: capacity,
    }
}

/// Partial update patch accepted by `POST /api/preferences`.
#[derive(Debug, Clone, Default, Deserialize)]
pub struct PreferencesPatch {
    /// New protection profile.
    pub mode: Option<ProtectionMode>,
    /// New theme (`system`, `dark`, `light`).
    pub theme: Option<UiTheme>,
    /// New language (`es`, `en`).
    pub language: Option<UiLanguage>,
    /// Toggle native desktop threat notifications.
    pub desktop_notifications: Option<bool>,
    /// Toggle session autostart.
    pub autostart_enabled: Option<bool>,
    /// Mark first-run welcome guide completed.
    pub onboarding_completed: Option<bool>,
}

/// Thread-safe persisted store for [`UiPreferences`].
pub struct PreferencesStore {
    path: PathBuf,
    inner: Mutex<UiPreferences>,
}

impl PreferencesStore {
    /// Opens or initializes `<quarantine_dir>/ui_prefs.json`.
    ///
    /// Complexity: $O(1)$ tiny JSON read.
    pub fn open(quarantine_dir: &Path) -> Self {
        let path = quarantine_dir.join(PREFS_FILE_NAME);
        let prefs = fs::read_to_string(&path)
            .ok()
            .and_then(|raw| serde_json::from_str::<UiPreferences>(&raw).ok())
            .unwrap_or_default();
        Self {
            path,
            inner: Mutex::new(prefs),
        }
    }

    /// Returns a cloned snapshot of current [`UiPreferences`].
    ///
    /// Complexity: $O(1)$ time and space.
    pub fn get(&self) -> UiResult<UiPreferences> {
        let guard = self.inner.lock().map_err(|_| UiError::LockPoisoned)?;
        Ok(guard.clone())
    }

    /// Applies `patch`, persists `ui_prefs.json`, and returns `(updated_prefs, mode_changed)`.
    ///
    /// Complexity: $O(1)$ time and tiny JSON write.
    pub fn update(&self, patch: &PreferencesPatch) -> UiResult<(UiPreferences, bool)> {
        let mut guard = self.inner.lock().map_err(|_| UiError::LockPoisoned)?;
        let old_mode = guard.mode;
        if let Some(m) = patch.mode {
            guard.mode = m;
        }
        if let Some(t) = patch.theme {
            guard.theme = t;
        }
        if let Some(l) = patch.language {
            guard.language = l;
        }
        if let Some(n) = patch.desktop_notifications {
            guard.desktop_notifications = n;
        }
        if let Some(a) = patch.autostart_enabled {
            guard.autostart_enabled = a;
        }
        if let Some(o) = patch.onboarding_completed {
            guard.onboarding_completed = o;
        }

        if let Some(parent) = self.path.parent() {
            let _ = fs::create_dir_all(parent);
        }
        if let Ok(json) = serde_json::to_string_pretty(&*guard)
            && let Err(err) = fs::write(&self.path, json)
        {
            warn!(path = %self.path.display(), error = %err, "failed persisting UI preferences");
        }

        let mode_changed = guard.mode != old_mode;
        Ok((guard.clone(), mode_changed))
    }

    /// Returns `true` when desktop threat notifications are enabled and not suppressed by Gaming mode.
    ///
    /// Complexity: $O(1)$ time and space.
    pub fn should_notify(&self) -> bool {
        self.inner
            .lock()
            .map(|p| p.desktop_notifications && !p.mode.profile().suppress_notifications)
            .unwrap_or(false)
    }

    /// Returns `true` when scheduled background sweeps should be deferred (Gaming mode,
    /// or BatterySaver mode while running on battery).
    ///
    /// Complexity: $O(1)$ time and space.
    pub fn should_defer_scheduled_scans(&self) -> bool {
        let Ok(guard) = self.inner.lock() else {
            return false;
        };
        match guard.mode {
            ProtectionMode::Gaming => true,
            ProtectionMode::BatterySaver => {
                // Defer when on battery or when battery sensor is unavailable in explicit BatterySaver mode.
                detect_power_status().on_battery.unwrap_or(true)
            }
            ProtectionMode::Balanced | ProtectionMode::Strict => false,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn mode_profiles_and_preferences_persistence_work() -> Result<(), Box<dyn std::error::Error>> {
        let strict = ProtectionMode::Strict.profile();
        let gaming = ProtectionMode::Gaming.profile();
        let balanced = ProtectionMode::Balanced.profile();

        assert!(strict.max_file_size_bytes > balanced.max_file_size_bytes);
        assert!(strict.malicious_threshold < balanced.malicious_threshold);
        assert!(gaming.suppress_notifications);
        assert!(gaming.defer_scheduled_scans);
        assert!(!balanced.suppress_notifications);

        let tmp = tempfile::tempdir()?;
        let store = PreferencesStore::open(tmp.path());
        assert_eq!(store.get()?.mode, ProtectionMode::Balanced);

        let (updated, changed) = store.update(&PreferencesPatch {
            mode: Some(ProtectionMode::Gaming),
            theme: Some(UiTheme::Light),
            language: Some(UiLanguage::En),
            onboarding_completed: Some(true),
            ..PreferencesPatch::default()
        })?;
        assert!(changed);
        assert_eq!(updated.mode, ProtectionMode::Gaming);
        assert!(!store.should_notify());
        assert!(store.should_defer_scheduled_scans());

        let reloaded = PreferencesStore::open(tmp.path()).get()?;
        assert_eq!(reloaded, updated);
        Ok(())
    }

    #[test]
    fn detects_linux_battery_status_from_sysfs_tree() -> Result<(), Box<dyn std::error::Error>> {
        let tmp = tempfile::tempdir()?;
        let bat0 = tmp.path().join("BAT0");
        fs::create_dir_all(&bat0)?;
        fs::write(bat0.join("type"), "Battery\n")?;
        fs::write(bat0.join("status"), "Discharging\n")?;
        fs::write(bat0.join("capacity"), "74\n")?;

        let status = detect_linux_power_supply(tmp.path());
        assert_eq!(status.on_battery, Some(true));
        assert_eq!(status.battery_percent, Some(74));
        Ok(())
    }
}
