//! Windows Service Control Manager (SCM) specification and safe `sc.exe` installers.
//!
//! Implemented strictly under `#![forbid(unsafe_code)]`, constructing exact SCM creation,
//! failure-recovery, and removal arguments while resolving `%SystemRoot%\System32\sc.exe`
//! explicitly without searching untrusted `PATH` entries.

use std::path::PathBuf;

use serde::{Deserialize, Serialize};

use crate::error::{DaemonError, DaemonResult};

/// Default Windows SCM service name registered by Aegis EDR.
pub const DEFAULT_WINDOWS_SERVICE_NAME: &str = "AegisEDR";

/// Default Windows SCM display name shown in `services.msc`.
pub const DEFAULT_WINDOWS_SERVICE_DISPLAY: &str = "Aegis EDR Security Service";

/// Declarative specification for registering `av-daemon.exe` with the Windows SCM.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct WindowsServiceSpec {
    /// Short Windows service key name (`AegisEDR`).
    pub service_name: String,
    /// Human-readable service display name.
    pub display_name: String,
    /// Service description shown in `services.msc`.
    pub description: String,
    /// Full path to `av-daemon.exe`.
    pub binary_path: PathBuf,
    /// Full path to `aegis.toml` configuration file passed via `--config`.
    pub config_path: PathBuf,
    /// Use delayed automatic startup (`start= delayed-auto`) to keep boot fast.
    pub delayed_auto_start: bool,
    /// Windows service logon account (`LocalSystem` by default).
    pub account: String,
}

impl Default for WindowsServiceSpec {
    fn default() -> Self {
        Self {
            service_name: DEFAULT_WINDOWS_SERVICE_NAME.to_string(),
            display_name: DEFAULT_WINDOWS_SERVICE_DISPLAY.to_string(),
            description: "Aegis EDR open-source real-time antivirus and endpoint security service"
                .to_string(),
            binary_path: PathBuf::from(r"C:\Program Files\AegisEDR\av-daemon.exe"),
            config_path: PathBuf::from(r"C:\ProgramData\AegisEDR\aegis.toml"),
            delayed_auto_start: true,
            account: "LocalSystem".to_string(),
        }
    }
}

impl WindowsServiceSpec {
    /// Validates that service identifiers contain no empty values or control characters.
    ///
    /// Complexity: $O(|service\_name| + |account|)$ time and $O(1)$ space.
    pub fn validate(&self) -> DaemonResult<()> {
        let valid_name = !self.service_name.is_empty()
            && self
                .service_name
                .chars()
                .all(|c| c.is_ascii_alphanumeric() || matches!(c, '_' | '-'));
        if !valid_name {
            return Err(DaemonError::InvalidConfig(format!(
                "invalid Windows service name '{}'",
                self.service_name
            )));
        }
        if self.binary_path.as_os_str().is_empty() || self.config_path.as_os_str().is_empty() {
            return Err(DaemonError::InvalidConfig(
                "Windows service binary_path and config_path must be non-empty".to_string(),
            ));
        }
        Ok(())
    }

    /// Builds `sc.exe create` arguments registering `av-daemon.exe --config <aegis.toml>`.
    ///
    /// Complexity: $O(|binary\_path| + |config\_path|)$ time and space.
    pub fn build_sc_create_args(&self) -> Vec<String> {
        let bin_cmd = format!(
            "\"{}\" --config \"{}\"",
            self.binary_path.display(),
            self.config_path.display()
        );
        let start_mode = if self.delayed_auto_start {
            "delayed-auto"
        } else {
            "auto"
        };
        vec![
            "create".to_string(),
            self.service_name.clone(),
            format!("binPath= {bin_cmd}"),
            format!("start= {start_mode}"),
            format!("DisplayName= {}", self.display_name),
            format!("obj= {}", self.account),
        ]
    }

    /// Builds `sc.exe description` arguments setting the service description.
    ///
    /// Complexity: $O(|description|)$ time and space.
    pub fn build_sc_description_args(&self) -> Vec<String> {
        vec![
            "description".to_string(),
            self.service_name.clone(),
            self.description.clone(),
        ]
    }

    /// Builds `sc.exe failure` arguments enabling automatic crash recovery restarts
    /// (5 s, 15 s, 60 s backoff with 24 h counter reset).
    ///
    /// Complexity: $O(1)$ time and space.
    pub fn build_sc_failure_args(&self) -> Vec<String> {
        vec![
            "failure".to_string(),
            self.service_name.clone(),
            "reset= 86400".to_string(),
            "actions= restart/5000/restart/15000/restart/60000".to_string(),
        ]
    }

    /// Builds `sc.exe delete` arguments to unregister the service cleanly.
    ///
    /// Complexity: $O(1)$ time and space.
    pub fn build_sc_delete_args(&self) -> Vec<String> {
        vec!["delete".to_string(), self.service_name.clone()]
    }
}

/// Resolves `%SystemRoot%\System32\sc.exe` explicitly without searching untrusted `PATH`.
///
/// Complexity: $O(1)$ time and space.
pub fn resolve_windows_sc_exe() -> PathBuf {
    let sys_root = std::env::var("SystemRoot").unwrap_or_else(|_| "C:\\Windows".to_string());
    PathBuf::from(sys_root).join("System32").join("sc.exe")
}

/// Registers the Windows SCM service and configures automatic recovery actions.
///
/// Returns [`DaemonError::InvalidConfig`] on non-Windows platforms.
///
/// Complexity: $O(1)$ OS service registration calls.
pub fn install_windows_service(spec: &WindowsServiceSpec) -> DaemonResult<()> {
    spec.validate()?;
    #[cfg(target_os = "windows")]
    {
        let sc = resolve_windows_sc_exe();
        run_sc_command(&sc, &spec.build_sc_create_args())?;
        run_sc_command(&sc, &spec.build_sc_description_args())?;
        run_sc_command(&sc, &spec.build_sc_failure_args())?;
        Ok(())
    }
    #[cfg(not(target_os = "windows"))]
    {
        Err(DaemonError::InvalidConfig(
            "Windows Service Control Manager installation is only supported on Windows".to_string(),
        ))
    }
}

/// Stops and unregisters the Windows SCM service.
///
/// Returns [`DaemonError::InvalidConfig`] on non-Windows platforms.
///
/// Complexity: $O(1)$ OS service removal calls.
pub fn uninstall_windows_service(spec: &WindowsServiceSpec) -> DaemonResult<()> {
    spec.validate()?;
    #[cfg(target_os = "windows")]
    {
        let sc = resolve_windows_sc_exe();
        let _ = std::process::Command::new(&sc)
            .args(["stop", &spec.service_name])
            .output();
        run_sc_command(&sc, &spec.build_sc_delete_args())?;
        Ok(())
    }
    #[cfg(not(target_os = "windows"))]
    {
        Err(DaemonError::InvalidConfig(
            "Windows Service Control Manager removal is only supported on Windows".to_string(),
        ))
    }
}

#[cfg(target_os = "windows")]
fn run_sc_command(sc_exe: &std::path::Path, args: &[String]) -> DaemonResult<()> {
    let out = std::process::Command::new(sc_exe).args(args).output()?;
    if !out.status.success() {
        let stderr = String::from_utf8_lossy(&out.stderr);
        let stdout = String::from_utf8_lossy(&out.stdout);
        return Err(DaemonError::InvalidConfig(format!(
            "sc.exe failed (code {:?}): {} {}",
            out.status.code(),
            stdout.trim(),
            stderr.trim()
        )));
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn windows_service_spec_builds_valid_scm_arguments() -> DaemonResult<()> {
        let spec = WindowsServiceSpec::default();
        spec.validate()?;

        let create_args = spec.build_sc_create_args();
        assert_eq!(create_args[0], "create");
        assert_eq!(create_args[1], "AegisEDR");
        assert!(create_args[2].contains("av-daemon.exe"));
        assert!(create_args[2].contains("aegis.toml"));
        assert_eq!(create_args[3], "start= delayed-auto");

        let failure_args = spec.build_sc_failure_args();
        assert_eq!(failure_args[0], "failure");
        assert!(failure_args[3].contains("restart/5000"));

        let delete_args = spec.build_sc_delete_args();
        assert_eq!(delete_args, vec!["delete", "AegisEDR"]);

        let bad = WindowsServiceSpec {
            service_name: "bad name; rm".to_string(),
            ..WindowsServiceSpec::default()
        };
        assert!(bad.validate().is_err());
        Ok(())
    }
}
