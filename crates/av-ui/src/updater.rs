//! Cryptographically verified (`Ed25519`) YARA-X signature updater for `av-ui`.
//!
//! Supports zero-trust atomic rule updates from either:
//! - A local bundle directory (`bundle_path`), verified and installed purely in Rust.
//! - A remote `https://` feed base URL (or loopback `http://127.0.0.1:`/`http://localhost:`
//!   for local verification) downloaded via system `curl` with strict URL validation,
//!   `2 MiB` file ceilings, `15 s` timeouts, pre-download `Ed25519` manifest validation,
//!   staging YARA-X compilation, atomic swap with rollback, and immediate live hot-reload.

use std::fs;
use std::path::{Component, Path, PathBuf};
use std::process::Command;

use av_core::{MANIFEST_FILENAME, SignedRuleManifest, apply_verified_rules_update};
use chrono::Utc;
use serde::{Deserialize, Serialize};
use tracing::info;

use crate::error::{UiError, UiResult};
use crate::state::UiState;

/// Maximum rule file size accepted during remote feed downloads (2 MiB anti-DoS cap).
const MAX_REMOTE_RULE_BYTES: &str = "2097152";

/// Maximum `manifest.json` size accepted during remote feed downloads (256 KiB).
const MAX_REMOTE_MANIFEST_BYTES: &str = "262144";

/// Per-request transfer timeout in seconds for remote rule downloads.
const REMOTE_TIMEOUT_SECS: &str = "15";

/// Result returned after atomically installing and hot-reloading signed YARA-X rules.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct UiRuleUpdateOutcome {
    /// Installed feed release version from the signed `manifest.json`.
    pub feed_version: String,
    /// Number of `.yar`/`.yara` files installed.
    pub files_installed: usize,
    /// Number of YARA-X rules compiled cleanly in staging.
    pub rules_compiled: usize,
    /// Number of active YARA-X rules loaded into the live [`av_core::ScanEngine`].
    pub rules_loaded: usize,
    /// New LRU [`av_core::VerdictCache`] generation after invalidation.
    pub cache_generation: u64,
    /// Source descriptor (`local:<path>` or `remote:<url>`).
    pub source: String,
    /// RFC 3339 UTC timestamp when the update completed.
    pub updated_at: String,
}

/// Validates that `raw_url` is a safe `https://` feed base URL (or loopback `http://` for testing)
/// with no whitespace, shell metacharacters, query/fragment components, or option injection.
///
/// Complexity: $O(|raw\_url|)$ time and space.
pub fn validate_feed_url(raw_url: &str) -> UiResult<String> {
    let trimmed = raw_url.trim().trim_end_matches('/');
    if trimmed.is_empty() || trimmed.len() > 512 || trimmed.starts_with('-') {
        return Err(UiError::InvalidConfig(
            "la URL del feed de firmas es inválida".to_string(),
        ));
    }

    let is_https = trimmed.starts_with("https://");
    let is_loopback_http = trimmed.starts_with("http://127.0.0.1:")
        || trimmed.starts_with("http://127.0.0.1/")
        || trimmed.starts_with("http://localhost:")
        || trimmed.starts_with("http://localhost/");

    if !is_https && !is_loopback_http {
        return Err(UiError::InvalidConfig(
            "por seguridad, la URL de actualización debe usar https:// (o loopback local)"
                .to_string(),
        ));
    }

    if trimmed
        .chars()
        .any(|c| c.is_whitespace() || c.is_control() || matches!(c, '?' | '#' | '\'' | '"' | ';'))
        || trimmed.contains("..")
    {
        return Err(UiError::InvalidConfig(
            "la URL del feed contiene caracteres o segmentos no permitidos".to_string(),
        ));
    }

    Ok(trimmed.to_string())
}

/// Applies a cryptographically signed `Ed25519` rule bundle from a local directory,
/// hot-reloads the live [`av_core::ScanEngine`], and invalidates the verdict cache.
///
/// Complexity: $O(\sum |rule\_file_i|)$ for Ed25519 + SHA-256 verification and compilation.
pub fn apply_local_signed_update(
    state: &UiState,
    bundle_dir: &Path,
    public_key_hex: &str,
) -> UiResult<UiRuleUpdateOutcome> {
    let summary =
        apply_verified_rules_update(bundle_dir, &state.config().rules_dir, public_key_hex)?;
    let (rules_loaded, cache_generation) = state.reload_rules()?;

    info!(
        feed_version = %summary.feed_version,
        files_installed = summary.files_installed,
        rules_loaded,
        "installed local Ed25519-signed YARA-X rule update from UI"
    );

    Ok(UiRuleUpdateOutcome {
        feed_version: summary.feed_version,
        files_installed: summary.files_installed,
        rules_compiled: summary.rules_compiled,
        rules_loaded,
        cache_generation,
        source: format!("local:{}", bundle_dir.display()),
        updated_at: Utc::now().to_rfc3339(),
    })
}

/// Downloads a signed `Ed25519` rule bundle from `feed_url` into a private staging directory,
/// verifies `manifest.json` paths and signature, downloads only declared `.yar` files within
/// strict size/time bounds, atomically swaps into `rules_dir`, and hot-reloads `ScanEngine`.
///
/// Complexity: $O(\sum |rule\_file_i|)$ network transfer, hashing, verification, and compilation.
pub fn apply_remote_signed_update(
    state: &UiState,
    feed_url: &str,
    public_key_hex: &str,
) -> UiResult<UiRuleUpdateOutcome> {
    let base_url = validate_feed_url(feed_url)?;
    let staging_dir = create_private_staging_dir(&state.config().quarantine_dir)?;
    let cleanup = TempDirGuard(staging_dir.clone());

    let manifest_url = format!("{base_url}/{MANIFEST_FILENAME}");
    let manifest_path = staging_dir.join(MANIFEST_FILENAME);
    download_bounded(&manifest_url, &manifest_path, MAX_REMOTE_MANIFEST_BYTES)?;

    let raw_manifest = fs::read_to_string(&manifest_path)?;
    let manifest: SignedRuleManifest = serde_json::from_str(&raw_manifest)
        .map_err(|err| UiError::InvalidConfig(format!("manifest.json remoto inválido: {err}")))?;

    if manifest.files.is_empty() || manifest.files.len() > 256 {
        return Err(UiError::InvalidConfig(
            "manifest.json remoto fuera de límites permitidos (1..=256 archivos)".to_string(),
        ));
    }

    for entry in &manifest.files {
        validate_safe_rule_relpath(&entry.path)?;
        let dest = staging_dir.join(&entry.path);
        if let Some(parent) = dest.parent() {
            fs::create_dir_all(parent)?;
        }
        let file_url = format!("{base_url}/{}", entry.path);
        download_bounded(&file_url, &dest, MAX_REMOTE_RULE_BYTES)?;
    }

    // Full Ed25519 strict verification + SHA-256 verification + YARA-X staging compilation + atomic swap.
    let summary =
        apply_verified_rules_update(&staging_dir, &state.config().rules_dir, public_key_hex)?;
    let (rules_loaded, cache_generation) = state.reload_rules()?;
    drop(cleanup);

    info!(
        feed_version = %summary.feed_version,
        files_installed = summary.files_installed,
        rules_loaded,
        feed_url = %base_url,
        "installed remote Ed25519-signed YARA-X rule update from UI"
    );

    Ok(UiRuleUpdateOutcome {
        feed_version: summary.feed_version,
        files_installed: summary.files_installed,
        rules_compiled: summary.rules_compiled,
        rules_loaded,
        cache_generation,
        source: format!("remote:{base_url}"),
        updated_at: Utc::now().to_rfc3339(),
    })
}

fn validate_safe_rule_relpath(rel: &str) -> UiResult<()> {
    if rel.is_empty() || rel.contains('\\') || rel.contains('\0') {
        return Err(UiError::InvalidConfig(format!(
            "ruta de regla insegura en manifest remoto: '{rel}'"
        )));
    }
    let path = Path::new(rel);
    if path.is_absolute() {
        return Err(UiError::InvalidConfig(format!(
            "ruta absoluta prohibida en manifest remoto: '{rel}'"
        )));
    }
    for comp in path.components() {
        if !matches!(comp, Component::Normal(_)) {
            return Err(UiError::InvalidConfig(format!(
                "segmento de ruta prohibido en manifest remoto: '{rel}'"
            )));
        }
    }
    let is_yara = path
        .extension()
        .and_then(|e| e.to_str())
        .is_some_and(|e| e.eq_ignore_ascii_case("yar") || e.eq_ignore_ascii_case("yara"));
    if !is_yara {
        return Err(UiError::InvalidConfig(format!(
            "extensión no permitida en manifest remoto: '{rel}'"
        )));
    }
    Ok(())
}

fn resolve_curl_binary() -> PathBuf {
    #[cfg(target_os = "windows")]
    {
        let sys_root = std::env::var("SystemRoot").unwrap_or_else(|_| "C:\\Windows".to_string());
        PathBuf::from(sys_root).join("System32").join("curl.exe")
    }
    #[cfg(not(target_os = "windows"))]
    {
        let usr_bin = PathBuf::from("/usr/bin/curl");
        if usr_bin.exists() {
            usr_bin
        } else {
            PathBuf::from("curl")
        }
    }
}

fn download_bounded(url: &str, dest: &Path, max_bytes: &str) -> UiResult<()> {
    let curl = resolve_curl_binary();
    let out = Command::new(&curl)
        .args([
            "-fsSL",
            "--proto",
            "=https,http",
            "--max-redirs",
            "3",
            "--max-time",
            REMOTE_TIMEOUT_SECS,
            "--max-filesize",
            max_bytes,
            "-o",
        ])
        .arg(dest)
        .arg("--")
        .arg(url)
        .output()
        .map_err(|err| {
            UiError::InvalidConfig(format!(
                "no se pudo ejecutar curl para descargar '{url}': {err}"
            ))
        })?;

    if !out.status.success() {
        let stderr = String::from_utf8_lossy(&out.stderr);
        return Err(UiError::InvalidConfig(format!(
            "falló la descarga de '{url}': {}",
            stderr.trim()
        )));
    }
    Ok(())
}

fn create_private_staging_dir(quarantine_dir: &Path) -> UiResult<PathBuf> {
    let mut rnd = [0u8; 8];
    getrandom::fill(&mut rnd).map_err(|err| UiError::Entropy(err.to_string()))?;
    let dir = quarantine_dir.join(format!(".feed_staging_{}", hex::encode(rnd)));
    fs::create_dir_all(&dir)?;
    Ok(dir)
}

struct TempDirGuard(PathBuf);

impl Drop for TempDirGuard {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.0);
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn validates_feed_urls_strictly() {
        assert_eq!(
            validate_feed_url("https://rules.aegis-edr.org/v1/")
                .ok()
                .as_deref(),
            Some("https://rules.aegis-edr.org/v1")
        );
        assert_eq!(
            validate_feed_url("http://127.0.0.1:8787/feed")
                .ok()
                .as_deref(),
            Some("http://127.0.0.1:8787/feed")
        );
        assert!(validate_feed_url("http://untrusted.example.com/feed").is_err());
        assert!(validate_feed_url("file:///etc/passwd").is_err());
        assert!(validate_feed_url("https://example.com/../../etc").is_err());
        assert!(validate_feed_url("https://example.com/feed?x=1").is_err());
        assert!(validate_feed_url("--output=/tmp/pwn").is_err());
    }
}
