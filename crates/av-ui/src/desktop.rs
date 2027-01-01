//! Native desktop integration helpers for `av-ui` (discrete threat notifications and
//! user-session autostart across Linux XDG and Windows HKCU Run).
//!
//! Operates strictly under `#![forbid(unsafe_code)]`, using direct argument arrays
//! (never shell interpolation) and graceful no-ops on headless servers.

use std::fs;
use std::path::{Path, PathBuf};
use std::process::Command;

use tracing::{debug, warn};

use crate::error::{UiError, UiResult};

/// XDG autostart desktop entry filename installed under `~/.config/autostart/`.
pub const LINUX_AUTOSTART_FILENAME: &str = "aegis-antivirus.desktop";

/// Windows registry value name installed under `HKCU\Software\Microsoft\Windows\CurrentVersion\Run`.
pub const WINDOWS_AUTOSTART_REG_VALUE: &str = "AegisAntivirus";

/// Sends a best-effort, non-blocking native desktop notification when a threat is blocked.
///
/// Silently becomes a no-op on headless Linux servers lacking `notify-send` or graphical sessions.
///
/// Complexity: $O(1)$ process spawn when available.
pub fn send_desktop_notification(title: &str, body: &str) {
    let clean_title = sanitize_notification_text(title);
    let clean_body = sanitize_notification_text(body);

    #[cfg(target_os = "linux")]
    {
        if std::env::var_os("DISPLAY").is_none() && std::env::var_os("WAYLAND_DISPLAY").is_none() {
            return;
        }
        let notify_bin = Path::new("/usr/bin/notify-send");
        if !notify_bin.exists() {
            return;
        }
        match Command::new(notify_bin)
            .args([
                "--app-name=Aegis Antivirus",
                "--urgency=normal",
                "--",
                &clean_title,
                &clean_body,
            ])
            .spawn()
        {
            Ok(_) => debug!("dispatched Linux desktop threat notification"),
            Err(err) => warn!(error = %err, "failed spawning notify-send"),
        }
    }

    #[cfg(target_os = "windows")]
    {
        let _ = (clean_title, clean_body);
        debug!("Windows desktop threat notification hook invoked");
    }

    #[cfg(not(any(target_os = "linux", target_os = "windows")))]
    {
        let _ = (clean_title, clean_body);
    }
}

/// Renders a standards-compliant Freedesktop XDG `.desktop` autostart file for Linux.
///
/// Complexity: $O(|exe| + |rules\_dir| + |quarantine\_dir|)$ string formatting.
pub fn render_xdg_autostart_desktop(
    exe_path: &Path,
    rules_dir: &Path,
    quarantine_dir: &Path,
) -> String {
    format!(
        "[Desktop Entry]\n\
         Type=Application\n\
         Version=1.0\n\
         Name=Aegis Antivirus\n\
         Comment=Protección automática ligera y local (Apache-2.0)\n\
         Exec=\"{}\" --rules \"{}\" --quarantine-dir \"{}\"\n\
         Terminal=false\n\
         X-GNOME-Autostart-enabled=true\n\
         Categories=System;Security;Utility;\n",
        exe_path.display(),
        rules_dir.display(),
        quarantine_dir.display()
    )
}

/// Builds safe `%SystemRoot%\System32\reg.exe` arguments to enable or disable user-session
/// autostart on Windows (`HKCU\Software\Microsoft\Windows\CurrentVersion\Run`).
///
/// Complexity: $O(1)$ time and space.
pub fn build_windows_autostart_reg_args(
    enabled: bool,
    exe_path: &Path,
    rules_dir: &Path,
    quarantine_dir: &Path,
) -> Vec<String> {
    let key = r"HKCU\Software\Microsoft\Windows\CurrentVersion\Run";
    if enabled {
        let cmd = format!(
            "\"{}\" --rules \"{}\" --quarantine-dir \"{}\"",
            exe_path.display(),
            rules_dir.display(),
            quarantine_dir.display()
        );
        vec![
            "add".to_string(),
            key.to_string(),
            "/v".to_string(),
            WINDOWS_AUTOSTART_REG_VALUE.to_string(),
            "/t".to_string(),
            "REG_SZ".to_string(),
            "/d".to_string(),
            cmd,
            "/f".to_string(),
        ]
    } else {
        vec![
            "delete".to_string(),
            key.to_string(),
            "/v".to_string(),
            WINDOWS_AUTOSTART_REG_VALUE.to_string(),
            "/f".to_string(),
        ]
    }
}

/// Installs or removes a Linux XDG autostart `.desktop` entry inside `autostart_dir`.
///
/// Complexity: $O(1)$ small file write or unlink.
pub fn apply_xdg_autostart_in_dir(
    autostart_dir: &Path,
    enabled: bool,
    exe_path: &Path,
    rules_dir: &Path,
    quarantine_dir: &Path,
) -> UiResult<PathBuf> {
    let entry_path = autostart_dir.join(LINUX_AUTOSTART_FILENAME);
    if enabled {
        fs::create_dir_all(autostart_dir)?;
        let content = render_xdg_autostart_desktop(exe_path, rules_dir, quarantine_dir);
        fs::write(&entry_path, content)?;
    } else if entry_path.exists() {
        fs::remove_file(&entry_path)?;
    }
    Ok(entry_path)
}

/// Enables or disables user-session autostart for the current OS target.
///
/// Complexity: $O(1)$ OS autostart file or registry update.
pub fn apply_session_autostart(
    enabled: bool,
    rules_dir: &Path,
    quarantine_dir: &Path,
) -> UiResult<String> {
    let exe_path = std::env::current_exe().unwrap_or_else(|_| PathBuf::from("av-ui"));

    #[cfg(target_os = "linux")]
    {
        let config_root = std::env::var_os("XDG_CONFIG_HOME")
            .map(PathBuf::from)
            .or_else(|| std::env::var_os("HOME").map(|h| PathBuf::from(h).join(".config")))
            .ok_or_else(|| {
                UiError::InvalidConfig(
                    "no se encontró $HOME ni $XDG_CONFIG_HOME para configurar inicio automático"
                        .to_string(),
                )
            })?;
        let autostart_dir = config_root.join("autostart");
        let entry = apply_xdg_autostart_in_dir(
            &autostart_dir,
            enabled,
            &exe_path,
            rules_dir,
            quarantine_dir,
        )?;
        Ok(entry.display().to_string())
    }

    #[cfg(target_os = "windows")]
    {
        let sys_root = std::env::var("SystemRoot").unwrap_or_else(|_| "C:\\Windows".to_string());
        let reg_exe = PathBuf::from(sys_root).join("System32").join("reg.exe");
        let args = build_windows_autostart_reg_args(enabled, &exe_path, rules_dir, quarantine_dir);
        let out = Command::new(&reg_exe).args(&args).output()?;
        if !out.status.success() && enabled {
            let stderr = String::from_utf8_lossy(&out.stderr);
            return Err(UiError::InvalidConfig(format!(
                "no se pudo registrar el inicio automático en Windows: {}",
                stderr.trim()
            )));
        }
        Ok(format!(
            "HKCU\\Software\\Microsoft\\Windows\\CurrentVersion\\Run\\{WINDOWS_AUTOSTART_REG_VALUE}"
        ))
    }

    #[cfg(not(any(target_os = "linux", target_os = "windows")))]
    {
        let _ = (enabled, exe_path, rules_dir, quarantine_dir);
        Ok("unsupported".to_string())
    }
}

fn sanitize_notification_text(raw: &str) -> String {
    raw.chars()
        .map(|c| if c.is_control() { ' ' } else { c })
        .take(220)
        .collect()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn renders_xdg_autostart_and_windows_reg_arguments() -> Result<(), Box<dyn std::error::Error>> {
        let tmp = tempfile::tempdir()?;
        let exe = Path::new("/usr/bin/av-ui");
        let rules = Path::new("/etc/aegis/rules");
        let vault = Path::new("/var/lib/aegis/quarantine");

        let entry = apply_xdg_autostart_in_dir(tmp.path(), true, exe, rules, vault)?;
        assert!(entry.exists());
        let content = fs::read_to_string(&entry)?;
        assert!(content.contains("Name=Aegis Antivirus"));
        assert!(content.contains("X-GNOME-Autostart-enabled=true"));
        assert!(content.contains("/usr/bin/av-ui"));

        apply_xdg_autostart_in_dir(tmp.path(), false, exe, rules, vault)?;
        assert!(!entry.exists());

        let win_add = build_windows_autostart_reg_args(
            true,
            Path::new(r"C:\Program Files\AegisEDR\av-ui.exe"),
            Path::new(r"C:\ProgramData\AegisEDR\rules"),
            Path::new(r"C:\ProgramData\AegisEDR\quarantine"),
        );
        assert_eq!(win_add[0], "add");
        assert!(win_add.contains(&WINDOWS_AUTOSTART_REG_VALUE.to_string()));

        let win_del = build_windows_autostart_reg_args(false, exe, rules, vault);
        assert_eq!(win_del[0], "delete");
        Ok(())
    }
}
