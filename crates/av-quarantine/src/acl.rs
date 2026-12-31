//! Cross-platform filesystem ACL hardening for the quarantine vault (`0o600`/`0o700` on Unix,
//! equivalent owner-only NTFS DACLs via `%SystemRoot%\System32\icacls.exe` on Windows).
//!
//! Operates strictly under `#![forbid(unsafe_code)]`, ensuring `master.key`, encrypted
//! `.qbin` blobs, `.aegis` forensic packages, and the vault directory cannot be read by
//! unprivileged sibling users on multi-user Linux or Windows workstations.

use std::ffi::OsString;
use std::path::{Path, PathBuf};

use serde::{Deserialize, Serialize};

use crate::error::QuarantineResult;

/// Canonical Windows well-known SID for `NT AUTHORITY\SYSTEM`.
pub const WINDOWS_SYSTEM_SID: &str = "*S-1-5-18";

/// Canonical Windows well-known SID for `BUILTIN\Administrators`.
pub const WINDOWS_ADMINISTRATORS_SID: &str = "*S-1-5-32-544";

/// Active platform ACL hardening mode applied to vault directories and sensitive files.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum VaultAclMode {
    /// POSIX owner-only mode bits (`0o700` directories, `0o600` files).
    UnixPosix0600,
    /// Windows NTFS explicit DACL with inheritance removed (`SYSTEM`, `Administrators`, owner).
    WindowsNtfsOwnerOnly,
    /// Fallback mode when running on platforms without POSIX or NTFS ACL semantics.
    BestEffort,
}

/// Reports which vault ACL hardening mechanism is active on the current OS target.
///
/// Complexity: $O(1)$ time and space.
pub const fn active_vault_acl_mode() -> VaultAclMode {
    #[cfg(unix)]
    {
        VaultAclMode::UnixPosix0600
    }
    #[cfg(target_os = "windows")]
    {
        VaultAclMode::WindowsNtfsOwnerOnly
    }
    #[cfg(not(any(unix, target_os = "windows")))]
    {
        VaultAclMode::BestEffort
    }
}

/// Resolves `%SystemRoot%\System32\icacls.exe` from the system environment without searching
/// untrusted `PATH` directories.
///
/// Complexity: $O(1)$ time and space.
pub fn resolve_windows_icacls_path() -> PathBuf {
    let sys_root = std::env::var("SystemRoot").unwrap_or_else(|_| "C:\\Windows".to_string());
    PathBuf::from(sys_root).join("System32").join("icacls.exe")
}

/// Builds strict owner-only `icacls.exe` arguments equivalent to POSIX `0o600` (files)
/// or `0o700` (directories).
///
/// Removes inherited ACEs (`/inheritance:r`) and grants Full Control (`F`) exclusively to
/// `NT AUTHORITY\SYSTEM`, `BUILTIN\Administrators`, and an optional sanitized local principal.
///
/// Complexity: $O(1)$ time and space.
pub fn build_ntfs_owner_only_icacls_args(
    path: &Path,
    is_directory: bool,
    current_user: Option<&str>,
) -> Vec<OsString> {
    let perm_suffix = if is_directory { "(OI)(CI)F" } else { "F" };
    let mut args = vec![
        path.as_os_str().to_os_string(),
        OsString::from("/inheritance:r"),
        OsString::from("/grant:r"),
        OsString::from(format!("{WINDOWS_SYSTEM_SID}:{perm_suffix}")),
        OsString::from("/grant:r"),
        OsString::from(format!("{WINDOWS_ADMINISTRATORS_SID}:{perm_suffix}")),
    ];

    if let Some(principal) = current_user.and_then(sanitize_windows_principal) {
        args.push(OsString::from("/grant:r"));
        args.push(OsString::from(format!("{principal}:{perm_suffix}")));
    }

    args.push(OsString::from("/Q"));
    args
}

/// Validates a Windows principal name (`DOMAIN\User` or `Username`) to ensure it contains
/// no control characters, colons, or option injection prefixes.
///
/// Complexity: $O(|raw|)$ time and space.
pub fn sanitize_windows_principal(raw: &str) -> Option<String> {
    let trimmed = raw.trim();
    if trimmed.is_empty() || trimmed.len() > 128 || trimmed.starts_with(['/', '-', '*']) {
        return None;
    }
    let valid = trimmed.chars().all(|c| {
        c.is_ascii_alphanumeric() || matches!(c, '\\' | '.' | '_' | '-' | ' ' | '@' | '$')
    });
    valid.then(|| trimmed.to_string())
}

/// Enforces owner-only file permissions (`0o600` on Unix, explicit NTFS DACL on Windows).
///
/// Complexity: $O(1)$ syscall or OS ACL invocation.
pub fn enforce_restricted_file_acl(path: &Path) -> QuarantineResult<()> {
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        std::fs::set_permissions(path, std::fs::Permissions::from_mode(0o600))
            .map_err(|err| crate::error::QuarantineError::io_with_path(path, err))?;
        Ok(())
    }

    #[cfg(target_os = "windows")]
    {
        apply_windows_icacls(path, false)
    }

    #[cfg(not(any(unix, target_os = "windows")))]
    {
        let _ = path;
        Ok(())
    }
}

/// Enforces owner-only directory permissions (`0o700` on Unix, explicit NTFS DACL on Windows).
///
/// Complexity: $O(1)$ syscall or OS ACL invocation.
pub fn enforce_restricted_dir_acl(path: &Path) -> QuarantineResult<()> {
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        std::fs::set_permissions(path, std::fs::Permissions::from_mode(0o700))
            .map_err(|err| crate::error::QuarantineError::io_with_path(path, err))?;
        Ok(())
    }

    #[cfg(target_os = "windows")]
    {
        apply_windows_icacls(path, true)
    }

    #[cfg(not(any(unix, target_os = "windows")))]
    {
        let _ = path;
        Ok(())
    }
}

#[cfg(target_os = "windows")]
fn current_windows_principal() -> Option<String> {
    let user = std::env::var("USERNAME").ok()?;
    let domain = std::env::var("USERDOMAIN").ok();
    let combined = match domain {
        Some(d) if !d.trim().is_empty() => format!("{}\\{}", d.trim(), user.trim()),
        _ => user,
    };
    sanitize_windows_principal(&combined)
}

#[cfg(target_os = "windows")]
fn apply_windows_icacls(path: &Path, is_directory: bool) -> QuarantineResult<()> {
    let icacls = resolve_windows_icacls_path();
    let principal = current_windows_principal();
    let args = build_ntfs_owner_only_icacls_args(path, is_directory, principal.as_deref());
    let output = std::process::Command::new(&icacls)
        .args(&args)
        .output()
        .map_err(|err| crate::error::QuarantineError::io_with_path(path, err))?;
    if !output.status.success() {
        let stderr = String::from_utf8_lossy(&output.stderr);
        tracing::warn!(
            path = %path.display(),
            status = ?output.status.code(),
            stderr = %stderr.trim(),
            "Windows icacls.exe returned non-zero status while tightening vault ACL"
        );
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn builds_strict_ntfs_owner_only_icacls_arguments() {
        let file_args = build_ntfs_owner_only_icacls_args(
            Path::new("C:\\ProgramData\\AegisEDR\\quarantine\\master.key"),
            false,
            Some("WORKSTATION\\Alice"),
        );
        let strings: Vec<String> = file_args
            .into_iter()
            .map(|a| a.to_string_lossy().into_owned())
            .collect();
        assert_eq!(strings[1], "/inheritance:r");
        assert!(strings.contains(&"*S-1-5-18:F".to_string()));
        assert!(strings.contains(&"*S-1-5-32-544:F".to_string()));
        assert!(strings.contains(&"WORKSTATION\\Alice:F".to_string()));

        let dir_args = build_ntfs_owner_only_icacls_args(
            Path::new("C:\\ProgramData\\AegisEDR\\quarantine"),
            true,
            Some("bad:injection"),
        );
        let dir_strings: Vec<String> = dir_args
            .into_iter()
            .map(|a| a.to_string_lossy().into_owned())
            .collect();
        assert!(dir_strings.contains(&"*S-1-5-18:(OI)(CI)F".to_string()));
        assert!(!dir_strings.iter().any(|s| s.contains("bad:injection")));
    }

    #[test]
    fn unix_enforces_0600_file_and_0700_directory_modes() -> Result<(), Box<dyn std::error::Error>>
    {
        let tmp = tempfile::tempdir()?;
        let sub = tmp.path().join("vault_acl_test");
        std::fs::create_dir_all(&sub)?;
        enforce_restricted_dir_acl(&sub)?;

        let secret = sub.join("master.key");
        std::fs::write(&secret, b"0123456789abcdef0123456789abcdef")?;
        enforce_restricted_file_acl(&secret)?;

        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            assert_eq!(active_vault_acl_mode(), VaultAclMode::UnixPosix0600);
            let dir_mode = std::fs::metadata(&sub)?.permissions().mode() & 0o777;
            let file_mode = std::fs::metadata(&secret)?.permissions().mode() & 0o777;
            assert_eq!(dir_mode, 0o700);
            assert_eq!(file_mode, 0o600);
        }
        Ok(())
    }
}
