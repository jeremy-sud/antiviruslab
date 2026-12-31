//! End-to-end integration tests for the Aegis EDR workspace (`av-core`, `av-quarantine`, `av-cli`).
//!
//! Validates:
//! 1. Standard `EICAR` detection using the workspace `rules/` YARA-X ruleset and `--json` CLI output.
//! 2. Resilience against corrupted/truncated ELF, PE, and ZIP files plus synthetic high-entropy
//!    and `W+X` binaries (zero panics, structured heuristic verdicts).
//! 3. Complete encrypted quarantine CLI workflow (`scan --quarantine` -> `quarantine list` ->
//!    `quarantine restore` -> audit history & `diagnose`).
//! 4. Layer 1 persistent SQLite WAL hash blocklist/allowlist enforcement via `av-cli`.

use std::fs;
use std::path::{Path, PathBuf};
use std::process::Command;

use av_core::SinglePassAnalyzer;
use av_quarantine::{BLOBS_SUBDIR, QuarantineManager};
use serde_json::Value;

const EICAR_BYTES: &[u8] = b"X5O!P%@AP[4\\PZX54(P^)7CC)7}$EICAR-STANDARD-ANTIVIRUS-TEST-FILE!$H+H*";
const EICAR_SHA256: &str = "275a021bbfb6489e54d471899f7db9d1663fc695ec2fe2a2c4538aabf651fd0f";

fn workspace_rules_dir() -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("../..")
        .join("rules")
}

fn av_cli_bin() -> &'static str {
    env!("CARGO_BIN_EXE_av-cli")
}

fn build_synthetic_wx_elf64() -> Vec<u8> {
    let shstrtab: &[u8] = b"\0.text\0.shstrtab\0";
    let text_payload = vec![0x90u8; 512];
    let text_offset: u64 = 64 + 56;
    let text_size = text_payload.len() as u64;
    let strtab_offset = text_offset + text_size;
    let shoff = strtab_offset + shstrtab.len() as u64;
    let total_size = shoff + 3 * 64;

    let mut buf = Vec::with_capacity(total_size as usize);
    buf.extend_from_slice(&[0x7f, b'E', b'L', b'F', 2, 1, 1, 0, 0, 0, 0, 0, 0, 0, 0, 0]);
    buf.extend_from_slice(&2u16.to_le_bytes()); // ET_EXEC
    buf.extend_from_slice(&62u16.to_le_bytes()); // EM_X86_64
    buf.extend_from_slice(&1u32.to_le_bytes());
    buf.extend_from_slice(&0x401000u64.to_le_bytes());
    buf.extend_from_slice(&64u64.to_le_bytes());
    buf.extend_from_slice(&shoff.to_le_bytes());
    buf.extend_from_slice(&0u32.to_le_bytes());
    buf.extend_from_slice(&64u16.to_le_bytes());
    buf.extend_from_slice(&56u16.to_le_bytes());
    buf.extend_from_slice(&1u16.to_le_bytes());
    buf.extend_from_slice(&64u16.to_le_bytes());
    buf.extend_from_slice(&3u16.to_le_bytes());
    buf.extend_from_slice(&2u16.to_le_bytes());

    // PT_LOAD with PF_R | PF_W | PF_X (7)
    buf.extend_from_slice(&1u32.to_le_bytes());
    buf.extend_from_slice(&7u32.to_le_bytes());
    buf.extend_from_slice(&0u64.to_le_bytes());
    buf.extend_from_slice(&0x400000u64.to_le_bytes());
    buf.extend_from_slice(&0x400000u64.to_le_bytes());
    buf.extend_from_slice(&total_size.to_le_bytes());
    buf.extend_from_slice(&total_size.to_le_bytes());
    buf.extend_from_slice(&0x1000u64.to_le_bytes());

    buf.extend_from_slice(&text_payload);
    buf.extend_from_slice(shstrtab);

    // SHT_NULL
    buf.extend_from_slice(&[0u8; 64]);

    // .text with SHF_WRITE | SHF_ALLOC | SHF_EXECINSTR (0x7)
    buf.extend_from_slice(&1u32.to_le_bytes());
    buf.extend_from_slice(&1u32.to_le_bytes());
    buf.extend_from_slice(&7u64.to_le_bytes());
    buf.extend_from_slice(&0x401000u64.to_le_bytes());
    buf.extend_from_slice(&text_offset.to_le_bytes());
    buf.extend_from_slice(&text_size.to_le_bytes());
    buf.extend_from_slice(&0u32.to_le_bytes());
    buf.extend_from_slice(&0u32.to_le_bytes());
    buf.extend_from_slice(&16u64.to_le_bytes());
    buf.extend_from_slice(&0u64.to_le_bytes());

    // .shstrtab
    buf.extend_from_slice(&7u32.to_le_bytes());
    buf.extend_from_slice(&3u32.to_le_bytes());
    buf.extend_from_slice(&0u64.to_le_bytes());
    buf.extend_from_slice(&0u64.to_le_bytes());
    buf.extend_from_slice(&strtab_offset.to_le_bytes());
    buf.extend_from_slice(&(shstrtab.len() as u64).to_le_bytes());
    buf.extend_from_slice(&0u32.to_le_bytes());
    buf.extend_from_slice(&0u32.to_le_bytes());
    buf.extend_from_slice(&1u64.to_le_bytes());
    buf.extend_from_slice(&0u64.to_le_bytes());

    buf
}

#[test]
fn cli_detects_eicar_and_executes_full_quarantine_restore_cycle()
-> Result<(), Box<dyn std::error::Error>> {
    let work = tempfile::tempdir()?;
    let scan_dir = work.path().join("samples");
    let vault_dir = work.path().join("vault");
    fs::create_dir_all(&scan_dir)?;

    let eicar_path = scan_dir.join("eicar.com");
    let clean_path = scan_dir.join("readme.txt");
    fs::write(&eicar_path, EICAR_BYTES)?;
    fs::write(&clean_path, b"Aegis EDR benign documentation file")?;

    // 1. Scan with --quarantine and --json
    let scan_out = Command::new(av_cli_bin())
        .args([
            "--json",
            "--quarantine-dir",
            &vault_dir.display().to_string(),
            "scan",
            "--rules",
            &workspace_rules_dir().display().to_string(),
            "--quarantine",
            &scan_dir.display().to_string(),
        ])
        .output()?;

    assert_eq!(scan_out.status.code(), Some(2));
    let scan_json: Value = serde_json::from_slice(&scan_out.stdout)?;
    assert_eq!(scan_json["summary"]["files_scanned"], 2);
    assert_eq!(scan_json["summary"]["clean_count"], 1);
    assert_eq!(scan_json["summary"]["malicious_count"], 1);
    assert!(scan_json["rules_loaded"].as_u64().unwrap_or(0) >= 3);

    let quarantined_arr = scan_json["quarantined"]
        .as_array()
        .ok_or("missing quarantined array")?;
    assert_eq!(quarantined_arr.len(), 1);
    let q_id = quarantined_arr[0]["quarantine_id"]
        .as_str()
        .ok_or("missing quarantine_id")?
        .to_string();
    assert_eq!(quarantined_arr[0]["sha256"], EICAR_SHA256);

    // Original EICAR file was removed; clean file untouched.
    assert!(!eicar_path.exists());
    assert!(clean_path.exists());

    // Encrypted blob in vault must not contain raw EICAR bytes.
    let blob_path = vault_dir.join(BLOBS_SUBDIR).join(format!("{q_id}.qbin"));
    let blob = fs::read(&blob_path)?;
    assert!(!blob.windows(EICAR_BYTES.len()).any(|w| w == EICAR_BYTES));

    // 2. `quarantine list --json` shows the active entry.
    let list_out = Command::new(av_cli_bin())
        .args([
            "--json",
            "--quarantine-dir",
            &vault_dir.display().to_string(),
            "quarantine",
            "list",
        ])
        .output()?;
    assert_eq!(list_out.status.code(), Some(0));
    let list_json: Value = serde_json::from_slice(&list_out.stdout)?;
    assert_eq!(list_json["count"], 1);
    assert_eq!(list_json["entries"][0]["id"], q_id);
    assert_eq!(list_json["entries"][0]["status"], "quarantined");

    // 3. `quarantine restore <ID> --json` decrypts, verifies SHA-256, and restores bytes.
    let restore_out = Command::new(av_cli_bin())
        .args([
            "--json",
            "--quarantine-dir",
            &vault_dir.display().to_string(),
            "quarantine",
            "restore",
            &q_id,
        ])
        .output()?;
    assert_eq!(restore_out.status.code(), Some(0));
    let restore_json: Value = serde_json::from_slice(&restore_out.stdout)?;
    assert_eq!(restore_json["id"], q_id);
    assert_eq!(restore_json["sha256"], EICAR_SHA256);
    assert_eq!(fs::read(&eicar_path)?, EICAR_BYTES);

    // 4. Active list is now empty; `--all` preserves restored audit record.
    let list_after = Command::new(av_cli_bin())
        .args([
            "--json",
            "--quarantine-dir",
            &vault_dir.display().to_string(),
            "quarantine",
            "list",
        ])
        .output()?;
    let list_after_json: Value = serde_json::from_slice(&list_after.stdout)?;
    assert_eq!(list_after_json["count"], 0);

    let list_all = Command::new(av_cli_bin())
        .args([
            "--json",
            "--quarantine-dir",
            &vault_dir.display().to_string(),
            "quarantine",
            "list",
            "--all",
        ])
        .output()?;
    let list_all_json: Value = serde_json::from_slice(&list_all.stdout)?;
    assert_eq!(list_all_json["count"], 1);
    assert_eq!(list_all_json["entries"][0]["status"], "restored");

    // 5. `diagnose --json` confirms SQLite WAL mode and loaded YARA rules.
    let diag_out = Command::new(av_cli_bin())
        .args([
            "--json",
            "--quarantine-dir",
            &vault_dir.display().to_string(),
            "diagnose",
            "--rules",
            &workspace_rules_dir().display().to_string(),
        ])
        .output()?;
    assert_eq!(diag_out.status.code(), Some(0));
    let diag_json: Value = serde_json::from_slice(&diag_out.stdout)?;
    assert_eq!(diag_json["sqlite_journal_mode"], "wal");
    assert!(diag_json["rules_loaded"].as_u64().unwrap_or(0) >= 3);
    Ok(())
}

#[test]
fn cli_is_resilient_against_corrupt_files_high_entropy_and_wx_elf()
-> Result<(), Box<dyn std::error::Error>> {
    let work = tempfile::tempdir()?;
    let samples = work.path().join("hostile");
    let vault = work.path().join("vault");
    fs::create_dir_all(&samples)?;

    // Truncated/corrupt ELF, PE, and ZIP files.
    fs::write(
        samples.join("corrupt.elf"),
        b"\x7fELF\x02\x01\x01\x00broken",
    )?;
    let mut corrupt_pe = vec![0u8; 70];
    corrupt_pe[0..2].copy_from_slice(b"MZ");
    corrupt_pe[0x3c..0x40].copy_from_slice(&0x40u32.to_le_bytes());
    corrupt_pe[0x40..0x44].copy_from_slice(b"PE\0\0");
    fs::write(samples.join("corrupt.exe"), corrupt_pe)?;
    fs::write(samples.join("corrupt.zip"), b"PK\x03\x04truncated_archive")?;

    // Synthetic high-entropy payload (entropy = 8.0).
    let mut high_entropy = Vec::with_capacity(4096);
    for _ in 0..16 {
        for b in 0u8..=255u8 {
            high_entropy.push(b);
        }
    }
    fs::write(samples.join("packed.blob"), high_entropy)?;

    // Synthetic valid ELF64 with simultaneous W+X section & segment.
    fs::write(samples.join("wx_binary.elf"), build_synthetic_wx_elf64())?;

    let output = Command::new(av_cli_bin())
        .args([
            "--json",
            "--quarantine-dir",
            &vault.display().to_string(),
            "scan",
            "--rules",
            &workspace_rules_dir().display().to_string(),
            &samples.display().to_string(),
        ])
        .output()?;

    // Exit code 2 because wx_binary.elf (W+X section + W+X segment = 90) is malicious.
    assert_eq!(output.status.code(), Some(2));
    let json: Value = serde_json::from_slice(&output.stdout)?;
    assert_eq!(json["summary"]["files_scanned"], 5);
    assert_eq!(json["summary"]["error_count"], 0);
    assert_eq!(json["summary"]["malicious_count"], 1);
    assert!(json["summary"]["suspicious_count"].as_u64().unwrap_or(0) >= 3);
    Ok(())
}

#[test]
fn cli_enforces_layer1_sqlite_hash_reputation_blocklist() -> Result<(), Box<dyn std::error::Error>>
{
    let work = tempfile::tempdir()?;
    let vault = work.path().join("vault");
    let custom_file = work.path().join("known_bad_custom.dat");
    let payload = b"unique benign-looking bytes tracked by Layer 1 hash blocklist";
    fs::write(&custom_file, payload)?;

    let metrics = SinglePassAnalyzer::analyze_bytes(payload);
    let manager = QuarantineManager::open(&vault)?;
    manager
        .store()
        .upsert_blocklist(&metrics.blake3, "blake3", "Custom.Blocklisted.Sample")?;

    let output = Command::new(av_cli_bin())
        .args([
            "--json",
            "--quarantine-dir",
            &vault.display().to_string(),
            "scan",
            "--rules",
            &workspace_rules_dir().display().to_string(),
            &custom_file.display().to_string(),
        ])
        .output()?;

    assert_eq!(output.status.code(), Some(2));
    let json: Value = serde_json::from_slice(&output.stdout)?;
    assert_eq!(json["summary"]["malicious_count"], 1);
    assert_eq!(
        json["summary"]["reports"][0]["indicators"][0]["code"],
        "HASH_BLOCKLISTED"
    );
    Ok(())
}
