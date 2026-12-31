//! Cryptographically signed (`Ed25519`) YARA-X rule feed verification and atomic update
//! with automatic rollback on invalid signatures, tampered files, or compilation failure.
//!
//! Security model:
//! - Every rule bundle contains a `manifest.json` listing all `.yar`/`.yara` relative paths,
//!   byte sizes, and `SHA-256` digests signed with `Ed25519` (`verify_strict`).
//! - Path traversal (`..`, absolute paths, non-YARA extensions) and extraneous unsigned rule
//!   files inside the bundle are rejected before compilation.
//! - Rules are pre-compiled in a staging directory via [`crate::yara::YaraEngine::from_directory`]
//!   prior to swapping into the live rules directory, ensuring zero downtime and automatic
//!   rollback if any step fails.

use std::collections::BTreeSet;
use std::fs;
use std::path::{Component, Path, PathBuf};

use chrono::Utc;
use ed25519_dalek::{
    PUBLIC_KEY_LENGTH, SECRET_KEY_LENGTH, SIGNATURE_LENGTH, Signature, Signer, SigningKey,
    VerifyingKey,
};
use serde::{Deserialize, Serialize};
use tracing::{info, warn};
use walkdir::WalkDir;
use zeroize::Zeroizing;

use crate::error::{EngineError, EngineResult};
use crate::hashing::SinglePassAnalyzer;
use crate::yara::YaraEngine;

/// Filename expected inside every signed rule feed bundle.
pub const MANIFEST_FILENAME: &str = "manifest.json";

/// Schema version of [`SignedRuleManifest`].
pub const FEED_SCHEMA_VERSION: u32 = 1;

/// Domain separation header prefixed to canonical manifest payloads before Ed25519 signing.
const SIGNATURE_DOMAIN_PREFIX: &str = "aegis-edr-rule-feed-v1";

/// Newly generated `Ed25519` signing keypair for publishing signed rule bundles.
///
/// The private seed hex string is wrapped in [`Zeroizing`] to scrub memory on drop.
#[derive(Clone)]
pub struct FeedKeyPair {
    /// Hex-encoded 32-byte `Ed25519` public verifying key (64 hex chars).
    pub public_key_hex: String,
    /// Hex-encoded 32-byte `Ed25519` private signing seed (64 hex chars, zeroized on drop).
    pub secret_key_hex: Zeroizing<String>,
}

impl std::fmt::Debug for FeedKeyPair {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("FeedKeyPair")
            .field("public_key_hex", &self.public_key_hex)
            .field("secret_key_hex", &"[REDACTED]")
            .finish()
    }
}

/// Integrity metadata for a single `.yar`/`.yara` rule file inside a signed feed bundle.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RuleFileDigest {
    /// Normalized relative POSIX path within the bundle (e.g., `test/eicar.yar`).
    pub path: String,
    /// Lowercase hex `SHA-256` digest of the file bytes.
    pub sha256: String,
    /// Exact byte length of the rule file.
    pub size_bytes: u64,
}

/// Signed JSON manifest describing a complete YARA-X rule bundle.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SignedRuleManifest {
    /// Manifest schema version (must equal [`FEED_SCHEMA_VERSION`]).
    pub schema_version: u32,
    /// Monotonic feed release version identifier (e.g., `2026.12.30-1`).
    pub feed_version: String,
    /// RFC 3339 UTC timestamp when the bundle was signed.
    pub issued_at: String,
    /// Deterministically sorted list of rule file digests covered by the signature.
    pub files: Vec<RuleFileDigest>,
    /// Lowercase hex-encoded 64-byte `Ed25519` signature over the canonical manifest payload.
    pub signature_hex: String,
}

/// Summary returned after atomically installing a verified rule feed update.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RuleUpdateSummary {
    /// Feed version installed from the verified manifest.
    pub feed_version: String,
    /// Number of `.yar`/`.yara` files installed.
    pub files_installed: usize,
    /// Number of YARA-X rules successfully compiled in staging before swap.
    pub rules_compiled: usize,
    /// Destination live rules directory updated.
    pub rules_dir: PathBuf,
}

/// Generates a fresh cryptographically random `Ed25519` keypair using OS entropy (`getrandom`).
///
/// Complexity: $O(1)$ time and space.
pub fn generate_feed_keypair() -> EngineResult<FeedKeyPair> {
    let mut seed = Zeroizing::new([0u8; SECRET_KEY_LENGTH]);
    getrandom::fill(&mut *seed).map_err(|err| {
        EngineError::SignatureVerification(format!("OS CSPRNG entropy failure: {err}"))
    })?;

    let signing = SigningKey::from_bytes(&seed);
    let public_key_hex = hex::encode(signing.verifying_key().to_bytes());
    let secret_key_hex = Zeroizing::new(hex::encode(signing.to_bytes()));

    Ok(FeedKeyPair {
        public_key_hex,
        secret_key_hex,
    })
}

/// Signs all `.yar`/`.yara` files in `bundle_dir` with `secret_key_hex`, pre-validates
/// YARA-X compilation, writes `manifest.json` into `bundle_dir`, and returns the manifest.
///
/// Complexity: $O(\sum |file_i|)$ for hashing, rule compilation, and signing.
pub fn sign_rules_bundle(
    bundle_dir: &Path,
    feed_version: &str,
    secret_key_hex: &str,
) -> EngineResult<SignedRuleManifest> {
    if feed_version.trim().is_empty() || feed_version.contains('\n') {
        return Err(EngineError::InvalidConfiguration(
            "feed_version must be non-empty and single-line".to_string(),
        ));
    }
    if !bundle_dir.is_dir() {
        return Err(EngineError::io_with_path(
            bundle_dir,
            std::io::Error::new(std::io::ErrorKind::NotFound, "bundle directory not found"),
        ));
    }

    // Pre-validate that the rules actually compile cleanly before signing.
    let _ = YaraEngine::from_directory(bundle_dir)?;

    let signing_key = parse_signing_key(secret_key_hex)?;
    let relative_paths = collect_yara_relative_paths(bundle_dir)?;
    if relative_paths.is_empty() {
        return Err(EngineError::InvalidConfiguration(
            "rule bundle contains zero .yar/.yara files".to_string(),
        ));
    }

    let mut files = Vec::with_capacity(relative_paths.len());
    for rel in relative_paths {
        let abs = bundle_dir.join(&rel);
        let metrics = SinglePassAnalyzer::analyze_file(&abs, None)?;
        files.push(RuleFileDigest {
            path: rel,
            sha256: metrics.sha256,
            size_bytes: metrics.size_bytes,
        });
    }

    let issued_at = Utc::now().to_rfc3339();
    let canonical = build_canonical_payload(FEED_SCHEMA_VERSION, feed_version, &issued_at, &files);
    let signature = signing_key.sign(canonical.as_bytes());

    let manifest = SignedRuleManifest {
        schema_version: FEED_SCHEMA_VERSION,
        feed_version: feed_version.to_string(),
        issued_at,
        files,
        signature_hex: hex::encode(signature.to_bytes()),
    };

    let manifest_path = bundle_dir.join(MANIFEST_FILENAME);
    let json = serde_json::to_string_pretty(&manifest).map_err(|err| {
        EngineError::SignatureVerification(format!("failed serializing manifest: {err}"))
    })?;
    fs::write(&manifest_path, json)
        .map_err(|err| EngineError::io_with_path(&manifest_path, err))?;

    Ok(manifest)
}

/// Strictly verifies a rule bundle's `Ed25519` signature, file paths, `SHA-256` digests,
/// and absence of unsigned extraneous `.yar`/`.yara` files.
///
/// Complexity: $O(\sum |file_i|)$ for file hashing and Ed25519 verification.
pub fn verify_rules_bundle(
    bundle_dir: &Path,
    public_key_hex: &str,
) -> EngineResult<SignedRuleManifest> {
    let manifest_path = bundle_dir.join(MANIFEST_FILENAME);
    let raw = fs::read_to_string(&manifest_path)
        .map_err(|err| EngineError::io_with_path(&manifest_path, err))?;

    let manifest: SignedRuleManifest = serde_json::from_str(&raw).map_err(|err| {
        EngineError::SignatureVerification(format!("malformed manifest.json: {err}"))
    })?;

    if manifest.schema_version != FEED_SCHEMA_VERSION {
        return Err(EngineError::SignatureVerification(format!(
            "unsupported manifest schema_version {} (expected {})",
            manifest.schema_version, FEED_SCHEMA_VERSION
        )));
    }
    if manifest.files.is_empty() {
        return Err(EngineError::SignatureVerification(
            "manifest lists zero rule files".to_string(),
        ));
    }

    let verifying_key = parse_verifying_key(public_key_hex)?;
    let signature = parse_signature(&manifest.signature_hex)?;

    // Validate paths before verifying files to defeat path traversal attacks.
    let mut declared_paths = BTreeSet::new();
    for entry in &manifest.files {
        validate_safe_relative_yara_path(&entry.path)?;
        if !declared_paths.insert(entry.path.clone()) {
            return Err(EngineError::SignatureVerification(format!(
                "duplicate rule path '{}' in manifest",
                entry.path
            )));
        }
    }

    let canonical = build_canonical_payload(
        manifest.schema_version,
        &manifest.feed_version,
        &manifest.issued_at,
        &manifest.files,
    );
    verifying_key
        .verify_strict(canonical.as_bytes(), &signature)
        .map_err(|_| {
            EngineError::SignatureVerification(
                "Ed25519 signature verification failed (invalid signature or untrusted key)"
                    .to_string(),
            )
        })?;

    // Reject any unsigned stray .yar/.yara file present in the bundle directory.
    let actual_paths: BTreeSet<String> = collect_yara_relative_paths(bundle_dir)?
        .into_iter()
        .collect();
    if actual_paths != declared_paths {
        return Err(EngineError::SignatureVerification(
            "bundle rule file set does not match signed manifest entries".to_string(),
        ));
    }

    // Verify every listed file's exact size and SHA-256 digest.
    for entry in &manifest.files {
        let abs = bundle_dir.join(&entry.path);
        let metrics = SinglePassAnalyzer::analyze_file(&abs, None)?;
        if metrics.size_bytes != entry.size_bytes
            || !metrics.sha256.eq_ignore_ascii_case(&entry.sha256)
        {
            return Err(EngineError::SignatureVerification(format!(
                "digest mismatch for '{}': expected sha256={} ({} B), actual sha256={} ({} B)",
                entry.path, entry.sha256, entry.size_bytes, metrics.sha256, metrics.size_bytes
            )));
        }
    }

    Ok(manifest)
}

/// Verifies a signed rule bundle (`Ed25519` + `SHA-256`), pre-compiles it in a staging
/// directory via `yara-x`, and atomically swaps it into `target_rules_dir` with automatic
/// rollback if any filesystem swap step fails.
///
/// Complexity: $O(\sum |file_i|)$ for verification, staging copy, and YARA-X compilation.
pub fn apply_verified_rules_update(
    bundle_dir: &Path,
    target_rules_dir: &Path,
    public_key_hex: &str,
) -> EngineResult<RuleUpdateSummary> {
    let manifest = verify_rules_bundle(bundle_dir, public_key_hex)?;

    let parent = target_rules_dir
        .parent()
        .filter(|p| !p.as_os_str().is_empty())
        .unwrap_or_else(|| Path::new("."));
    fs::create_dir_all(parent).map_err(|err| EngineError::io_with_path(parent, err))?;

    let nonce = random_suffix()?;
    let target_name = target_rules_dir
        .file_name()
        .and_then(|n| n.to_str())
        .unwrap_or("rules");
    let staging_dir = parent.join(format!(".{target_name}.staging-{nonce}"));
    let backup_dir = parent.join(format!(".{target_name}.backup-{nonce}"));

    // Stage only the manifest-verified files + manifest.json.
    if let Err(err) = stage_verified_files(bundle_dir, &staging_dir, &manifest) {
        let _ = fs::remove_dir_all(&staging_dir);
        return Err(err);
    }

    // Compile all staged rules before touching the live rules directory.
    let compiled = match YaraEngine::from_directory(&staging_dir) {
        Ok(engine) => engine,
        Err(err) => {
            let _ = fs::remove_dir_all(&staging_dir);
            return Err(err);
        }
    };
    let rules_compiled = compiled.rule_count();

    // Atomic directory swap with rollback protection.
    let had_existing = target_rules_dir.exists();
    if had_existing && let Err(err) = fs::rename(target_rules_dir, &backup_dir) {
        let _ = fs::remove_dir_all(&staging_dir);
        return Err(EngineError::io_with_path(target_rules_dir, err));
    }

    if let Err(err) = fs::rename(&staging_dir, target_rules_dir) {
        warn!(
            target = %target_rules_dir.display(),
            error = %err,
            "failed swapping staged rules directory; rolling back to previous backup"
        );
        if had_existing {
            let _ = fs::rename(&backup_dir, target_rules_dir);
        }
        let _ = fs::remove_dir_all(&staging_dir);
        return Err(EngineError::io_with_path(target_rules_dir, err));
    }

    if had_existing && let Err(err) = fs::remove_dir_all(&backup_dir) {
        warn!(
            backup = %backup_dir.display(),
            error = %err,
            "failed cleaning up previous rules backup directory"
        );
    }

    info!(
        feed_version = %manifest.feed_version,
        files_installed = manifest.files.len(),
        rules_compiled,
        rules_dir = %target_rules_dir.display(),
        "applied verified Ed25519 YARA-X rule update"
    );

    Ok(RuleUpdateSummary {
        feed_version: manifest.feed_version,
        files_installed: manifest.files.len(),
        rules_compiled,
        rules_dir: target_rules_dir.to_path_buf(),
    })
}

fn stage_verified_files(
    bundle_dir: &Path,
    staging_dir: &Path,
    manifest: &SignedRuleManifest,
) -> EngineResult<()> {
    fs::create_dir_all(staging_dir).map_err(|err| EngineError::io_with_path(staging_dir, err))?;

    for entry in &manifest.files {
        let src = bundle_dir.join(&entry.path);
        let dst = staging_dir.join(&entry.path);
        if let Some(parent) = dst.parent() {
            fs::create_dir_all(parent).map_err(|err| EngineError::io_with_path(parent, err))?;
        }
        fs::copy(&src, &dst).map_err(|err| EngineError::io_with_path(&dst, err))?;
    }

    let manifest_src = bundle_dir.join(MANIFEST_FILENAME);
    let manifest_dst = staging_dir.join(MANIFEST_FILENAME);
    fs::copy(&manifest_src, &manifest_dst)
        .map_err(|err| EngineError::io_with_path(&manifest_dst, err))?;

    Ok(())
}

fn build_canonical_payload(
    schema_version: u32,
    feed_version: &str,
    issued_at: &str,
    files: &[RuleFileDigest],
) -> String {
    let mut sorted: Vec<&RuleFileDigest> = files.iter().collect();
    sorted.sort_by(|a, b| a.path.cmp(&b.path));

    let mut out =
        format!("{SIGNATURE_DOMAIN_PREFIX}\n{schema_version}\n{feed_version}\n{issued_at}\n");
    for file in sorted {
        out.push_str(&format!(
            "{}:{}:{}\n",
            file.path,
            file.sha256.to_ascii_lowercase(),
            file.size_bytes
        ));
    }
    out
}

fn collect_yara_relative_paths(root: &Path) -> EngineResult<Vec<String>> {
    let mut paths = Vec::new();
    for entry_res in WalkDir::new(root).follow_links(false) {
        let entry = entry_res.map_err(|err| {
            let io_err = err
                .into_io_error()
                .unwrap_or_else(|| std::io::Error::other("directory walk error"));
            EngineError::io_with_path(root, io_err)
        })?;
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
        let rel = path.strip_prefix(root).map_err(|err| {
            EngineError::SignatureVerification(format!("failed computing relative path: {err}"))
        })?;
        let rel_posix = rel
            .components()
            .map(|c| c.as_os_str().to_string_lossy().into_owned())
            .collect::<Vec<_>>()
            .join("/");
        validate_safe_relative_yara_path(&rel_posix)?;
        paths.push(rel_posix);
    }
    paths.sort();
    Ok(paths)
}

fn validate_safe_relative_yara_path(rel: &str) -> EngineResult<()> {
    if rel.is_empty() || rel.contains('\\') || rel.contains('\0') {
        return Err(EngineError::SignatureVerification(format!(
            "unsafe rule path in manifest: '{rel}'"
        )));
    }
    let path = Path::new(rel);
    for comp in path.components() {
        if !matches!(comp, Component::Normal(_)) {
            return Err(EngineError::SignatureVerification(format!(
                "path traversal rejected in manifest: '{rel}'"
            )));
        }
    }
    let valid_ext = path
        .extension()
        .and_then(|e| e.to_str())
        .is_some_and(|e| e.eq_ignore_ascii_case("yar") || e.eq_ignore_ascii_case("yara"));
    if !valid_ext {
        return Err(EngineError::SignatureVerification(format!(
            "non-YARA file rejected in manifest: '{rel}'"
        )));
    }
    Ok(())
}

fn parse_signing_key(secret_key_hex: &str) -> EngineResult<SigningKey> {
    let raw = Zeroizing::new(hex::decode(secret_key_hex.trim()).map_err(|err| {
        EngineError::SignatureVerification(format!("invalid secret key hex: {err}"))
    })?);
    let seed: [u8; SECRET_KEY_LENGTH] = raw.as_slice().try_into().map_err(|_| {
        EngineError::SignatureVerification(format!(
            "invalid Ed25519 secret key length: expected {SECRET_KEY_LENGTH} bytes, found {}",
            raw.len()
        ))
    })?;
    Ok(SigningKey::from_bytes(&seed))
}

fn parse_verifying_key(public_key_hex: &str) -> EngineResult<VerifyingKey> {
    let raw = hex::decode(public_key_hex.trim()).map_err(|err| {
        EngineError::SignatureVerification(format!("invalid public key hex: {err}"))
    })?;
    let bytes: [u8; PUBLIC_KEY_LENGTH] = raw.as_slice().try_into().map_err(|_| {
        EngineError::SignatureVerification(format!(
            "invalid Ed25519 public key length: expected {PUBLIC_KEY_LENGTH} bytes, found {}",
            raw.len()
        ))
    })?;
    VerifyingKey::from_bytes(&bytes).map_err(|err| {
        EngineError::SignatureVerification(format!("invalid Ed25519 public key point: {err}"))
    })
}

fn parse_signature(sig_hex: &str) -> EngineResult<Signature> {
    let raw = hex::decode(sig_hex.trim()).map_err(|err| {
        EngineError::SignatureVerification(format!("invalid signature hex: {err}"))
    })?;
    let bytes: [u8; SIGNATURE_LENGTH] = raw.as_slice().try_into().map_err(|_| {
        EngineError::SignatureVerification(format!(
            "invalid Ed25519 signature length: expected {SIGNATURE_LENGTH} bytes, found {}",
            raw.len()
        ))
    })?;
    Ok(Signature::from_bytes(&bytes))
}

fn random_suffix() -> EngineResult<String> {
    let mut buf = [0u8; 8];
    getrandom::fill(&mut buf).map_err(|err| {
        EngineError::SignatureVerification(format!("failed generating staging nonce: {err}"))
    })?;
    Ok(hex::encode(buf))
}

#[cfg(test)]
mod tests {
    use super::*;

    const VALID_RULE: &str = r#"
        rule Feed_Test_Rule {
            meta:
                severity = "high"
            strings:
                $s = "AEGIS_FEED_MARKER"
            condition:
                $s
        }
    "#;

    #[test]
    fn signs_verifies_and_applies_atomic_rule_update() -> Result<(), Box<dyn std::error::Error>> {
        let tmp = tempfile::tempdir()?;
        let bundle = tmp.path().join("bundle");
        let live = tmp.path().join("rules");
        fs::create_dir_all(bundle.join("malware"))?;
        fs::create_dir_all(&live)?;
        fs::write(live.join("old.yar"), "rule Old_Rule { condition: false }")?;
        fs::write(bundle.join("malware/feed.yar"), VALID_RULE)?;

        let kp = generate_feed_keypair()?;
        let manifest = sign_rules_bundle(&bundle, "2026.12.30-1", &kp.secret_key_hex)?;
        assert_eq!(manifest.files.len(), 1);
        assert_eq!(manifest.files[0].path, "malware/feed.yar");

        let summary = apply_verified_rules_update(&bundle, &live, &kp.public_key_hex)?;
        assert_eq!(summary.feed_version, "2026.12.30-1");
        assert_eq!(summary.files_installed, 1);
        assert_eq!(summary.rules_compiled, 1);
        assert!(live.join("malware/feed.yar").exists());
        assert!(!live.join("old.yar").exists());
        Ok(())
    }

    #[test]
    fn rejects_tampered_rule_and_preserves_live_rules() -> Result<(), Box<dyn std::error::Error>> {
        let tmp = tempfile::tempdir()?;
        let bundle = tmp.path().join("bundle");
        let live = tmp.path().join("rules");
        fs::create_dir_all(&bundle)?;
        fs::create_dir_all(&live)?;
        fs::write(live.join("keep.yar"), "rule Keep_Me { condition: false }")?;
        fs::write(bundle.join("good.yar"), VALID_RULE)?;

        let kp = generate_feed_keypair()?;
        let _ = sign_rules_bundle(&bundle, "2026.12.30-2", &kp.secret_key_hex)?;

        // Tamper with the rule file after signing.
        fs::write(bundle.join("good.yar"), "rule Tampered { condition: true }")?;

        let err = apply_verified_rules_update(&bundle, &live, &kp.public_key_hex);
        assert!(matches!(err, Err(EngineError::SignatureVerification(_))));
        // Existing live rules remain intact.
        assert!(live.join("keep.yar").exists());
        assert!(!live.join("good.yar").exists());
        Ok(())
    }

    #[test]
    fn rejects_wrong_public_key() -> Result<(), Box<dyn std::error::Error>> {
        let tmp = tempfile::tempdir()?;
        let bundle = tmp.path().join("bundle");
        fs::create_dir_all(&bundle)?;
        fs::write(bundle.join("good.yar"), VALID_RULE)?;

        let signer = generate_feed_keypair()?;
        let other = generate_feed_keypair()?;
        let _ = sign_rules_bundle(&bundle, "2026.12.30-3", &signer.secret_key_hex)?;

        let err = verify_rules_bundle(&bundle, &other.public_key_hex);
        assert!(matches!(err, Err(EngineError::SignatureVerification(_))));
        Ok(())
    }
}
