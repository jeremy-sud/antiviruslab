//! Reproducible performance benchmark and clean/malicious corpus evaluation for Aegis EDR 1.0 LTS.
//!
//! Run in release mode for accurate measurements:
//! ```bash
//! cargo run --release -p av-core --example benchmark_corpus
//! ```

use std::fs;
use std::io::Write;
use std::path::PathBuf;
use std::sync::Arc;
use std::time::Instant;

use av_core::{
    InMemoryHashStore, ScanConfig, ScanEngine, SinglePassAnalyzer, Verdict, VerdictCache,
    YaraEngine,
};
use base64::Engine as _;

type BenchResult = Result<(), Box<dyn std::error::Error>>;

struct XorShift64(u64);

impl XorShift64 {
    fn next_u64(&mut self) -> u64 {
        let mut x = self.0;
        x ^= x << 13;
        x ^= x >> 7;
        x ^= x << 17;
        self.0 = x;
        x
    }

    fn fill_high_entropy(&mut self, len: usize) -> Vec<u8> {
        let mut out = Vec::with_capacity(len);
        while out.len() < len {
            out.extend_from_slice(&self.next_u64().to_le_bytes());
        }
        out.truncate(len);
        out
    }
}

fn eicar_bytes() -> Vec<u8> {
    let a = "X5O!P%@AP[4\\PZX54(P^)7CC)7}";
    let b = "$EICAR-STANDARD-ANTIVIRUS-TEST-FILE!$H+H*";
    format!("{a}{b}").into_bytes()
}

fn build_synthetic_elf64(wx_and_packed: bool, code_payload: &[u8]) -> Vec<u8> {
    let shstrtab: &[u8] = if wx_and_packed {
        b"\0UPX0\0.shstrtab\0"
    } else {
        b"\0.text\0.shstrtab\0"
    };
    let text_offset = 64usize;
    let shstrtab_offset = text_offset + code_payload.len();
    let shoff = (shstrtab_offset + shstrtab.len() + 7) & !7;
    let total_size = shoff + 3 * 64;
    let mut buf = vec![0u8; total_size];

    // ELF64 header
    buf[0..4].copy_from_slice(b"\x7fELF");
    buf[4] = 2; // 64-bit
    buf[5] = 1; // little-endian
    buf[6] = 1; // version
    buf[16..18].copy_from_slice(&2u16.to_le_bytes()); // ET_EXEC
    buf[18..20].copy_from_slice(&62u16.to_le_bytes()); // EM_X86_64
    buf[20..24].copy_from_slice(&1u32.to_le_bytes());
    buf[40..48].copy_from_slice(&(shoff as u64).to_le_bytes());
    buf[52..54].copy_from_slice(&64u16.to_le_bytes()); // ehsize
    buf[58..60].copy_from_slice(&64u16.to_le_bytes()); // shentsize
    buf[60..62].copy_from_slice(&3u16.to_le_bytes()); // shnum
    buf[62..64].copy_from_slice(&2u16.to_le_bytes()); // shstrndx

    buf[text_offset..text_offset + code_payload.len()].copy_from_slice(code_payload);
    buf[shstrtab_offset..shstrtab_offset + shstrtab.len()].copy_from_slice(shstrtab);

    // Section 1: .text or UPX0
    let s1 = shoff + 64;
    let flags: u64 = if wx_and_packed {
        0x1 | 0x2 | 0x4
    } else {
        0x2 | 0x4
    };
    buf[s1..s1 + 4].copy_from_slice(&1u32.to_le_bytes()); // sh_name
    buf[s1 + 4..s1 + 8].copy_from_slice(&1u32.to_le_bytes()); // SHT_PROGBITS
    buf[s1 + 8..s1 + 16].copy_from_slice(&flags.to_le_bytes());
    buf[s1 + 24..s1 + 32].copy_from_slice(&(text_offset as u64).to_le_bytes());
    buf[s1 + 32..s1 + 40].copy_from_slice(&(code_payload.len() as u64).to_le_bytes());

    // Section 2: .shstrtab
    let s2 = shoff + 128;
    let strtab_name_idx: u32 = if wx_and_packed { 6 } else { 7 };
    buf[s2..s2 + 4].copy_from_slice(&strtab_name_idx.to_le_bytes());
    buf[s2 + 4..s2 + 8].copy_from_slice(&3u32.to_le_bytes()); // SHT_STRTAB
    buf[s2 + 24..s2 + 32].copy_from_slice(&(shstrtab_offset as u64).to_le_bytes());
    buf[s2 + 32..s2 + 40].copy_from_slice(&(shstrtab.len() as u64).to_le_bytes());

    buf
}

fn make_zip_bytes(entries: &[(&str, &[u8])]) -> Result<Vec<u8>, Box<dyn std::error::Error>> {
    let mut cursor = std::io::Cursor::new(Vec::new());
    {
        let mut writer = zip::ZipWriter::new(&mut cursor);
        let opts = zip::write::SimpleFileOptions::default()
            .compression_method(zip::CompressionMethod::Deflated);
        for (name, bytes) in entries {
            writer.start_file(*name, opts)?;
            writer.write_all(bytes)?;
        }
        writer.finish()?;
    }
    Ok(cursor.into_inner())
}

fn percentile_us(sorted_us: &[u64], pct: f64) -> u64 {
    if sorted_us.is_empty() {
        return 0;
    }
    let idx = ((sorted_us.len() - 1) as f64 * pct).round() as usize;
    sorted_us[idx.min(sorted_us.len() - 1)]
}

fn read_linux_rss_kib() -> (Option<u64>, Option<u64>) {
    #[cfg(target_os = "linux")]
    {
        let Ok(text) = fs::read_to_string("/proc/self/status") else {
            return (None, None);
        };
        let mut rss = None;
        let mut hwm = None;
        for line in text.lines() {
            if let Some(rest) = line.strip_prefix("VmRSS:") {
                rss = rest.split_whitespace().next().and_then(|v| v.parse().ok());
            } else if let Some(rest) = line.strip_prefix("VmHWM:") {
                hwm = rest.split_whitespace().next().and_then(|v| v.parse().ok());
            }
        }
        (rss, hwm)
    }
    #[cfg(not(target_os = "linux"))]
    {
        (None, None)
    }
}

fn main() -> BenchResult {
    let rules_dir = PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .join("../..")
        .join("rules");
    let yara = YaraEngine::from_directory(&rules_dir)?;
    let rules_loaded = yara.rule_count();

    let mut block_store = InMemoryHashStore::new();
    let mut rng = XorShift64(0xAE61_5100_2026_1231);

    let mut blocklisted_samples: Vec<(String, Vec<u8>)> = Vec::new();
    for i in 0..4 {
        let payload = format!("custom_blocklisted_sample_payload_{i}").into_bytes();
        let sha = SinglePassAnalyzer::analyze_bytes(&payload).sha256;
        block_store.block_hash(&sha, format!("Bench.Blocklist.{i}"));
        blocklisted_samples.push((format!("blocklisted_{i}.bin"), payload));
    }

    let cache = Arc::new(VerdictCache::new(1024));
    let engine = ScanEngine::new(yara, ScanConfig::default())?
        .with_reputation(Arc::new(block_store))
        .with_verdict_cache(Arc::clone(&cache));

    // 1. Single-pass SHA-256 + BLAKE3 + Shannon entropy throughput (16 MiB x 8 = 128 MiB).
    let buf_16m = vec![b'A'; 16 * 1024 * 1024];
    let t0 = Instant::now();
    for _ in 0..8 {
        let m = SinglePassAnalyzer::analyze_bytes(&buf_16m);
        std::hint::black_box(m);
    }
    let hash_secs = t0.elapsed().as_secs_f64();
    let hash_mbps = (128.0) / hash_secs;

    // 2. Full 4-layer ScanEngine::scan_bytes throughput (1 MiB x 32 = 32 MiB).
    let buf_1m = "Aegis EDR clean benchmark line for throughput measurement.\n"
        .repeat(18_000)
        .into_bytes();
    let mut byte_latencies_us = Vec::with_capacity(32);
    let t1 = Instant::now();
    for i in 0..32 {
        let s = Instant::now();
        let rep = engine.scan_bytes(&format!("bench_{i}.txt"), &buf_1m)?;
        byte_latencies_us.push(s.elapsed().as_micros() as u64);
        std::hint::black_box(rep);
    }
    let scan_secs = t1.elapsed().as_secs_f64();
    let scan_mbps = (buf_1m.len() as f64 * 32.0 / (1024.0 * 1024.0)) / scan_secs;
    byte_latencies_us.sort_unstable();

    // 3. Parallel directory scanning (100 files x 100 KiB = 10 MiB) — cold vs cached.
    let tmp = tempfile::tempdir()?;
    let file_100k = "Benign workspace source content line 0123456789.\n".repeat(2_048);
    for i in 0..100 {
        fs::write(tmp.path().join(format!("doc_{i:03}.txt")), &file_100k)?;
    }
    let total_dir_mb = (file_100k.len() as f64 * 100.0) / (1024.0 * 1024.0);

    let t_cold = Instant::now();
    let cold_summary = engine.scan_directory(tmp.path())?;
    let cold_secs = t_cold.elapsed().as_secs_f64();
    let cold_mbps = total_dir_mb / cold_secs;

    let t_warm = Instant::now();
    let warm_summary = engine.scan_directory(tmp.path())?;
    let warm_secs = t_warm.elapsed().as_secs_f64();
    let warm_mbps = total_dir_mb / warm_secs;

    // 4. Per-file 64 KiB cold vs cached latency percentiles (200 iterations).
    let lat_file = tmp.path().join("latency_64k.txt");
    fs::write(&lat_file, "Aegis latency test line.\n".repeat(2_600))?;
    let mut cold_file_us = Vec::with_capacity(100);
    for _ in 0..100 {
        cache.invalidate_all();
        let s = Instant::now();
        let rep = engine.scan_file(&lat_file)?;
        cold_file_us.push(s.elapsed().as_micros() as u64);
        std::hint::black_box(rep);
    }
    cold_file_us.sort_unstable();

    let mut warm_file_us = Vec::with_capacity(200);
    for _ in 0..200 {
        let s = Instant::now();
        let rep = engine.scan_file(&lat_file)?;
        warm_file_us.push(s.elapsed().as_micros() as u64);
        std::hint::black_box(rep);
    }
    warm_file_us.sort_unstable();

    // 5. Clean vs. Malicious/Threat Corpus Evaluation (60 clean, 20 threat).
    let mut clean_samples: Vec<(String, Vec<u8>)> = Vec::new();
    for i in 0..15 {
        clean_samples.push((
            format!("clean_doc_{i}.md"),
            format!("# Report {i}\nNormal prose and JSON {{\"ok\": true, \"id\": {i}}}.\n")
                .into_bytes(),
        ));
    }
    let benign_scripts = [
        "#!/usr/bin/env bash\nset -euo pipefail\necho 'backup complete'\n",
        "def add(a, b):\n    return a + b\nprint(add(2, 3))\n",
        "Get-ChildItem -Path C:\\Logs | Sort-Object LastWriteTime -Descending\n",
        "export function greet(name) { return `Hello, ${name}`; }\n",
        "fn main() { println!(\"hello world\"); }\n",
    ];
    for i in 0..15 {
        clean_samples.push((
            format!("clean_script_{i}.txt"),
            benign_scripts[i % benign_scripts.len()].as_bytes().to_vec(),
        ));
    }
    for i in 0..10 {
        let clean_code = vec![0x90u8; 512]; // NOP sled / low-entropy normal code
        clean_samples.push((
            format!("clean_elf_{i}.bin"),
            build_synthetic_elf64(false, &clean_code),
        ));
    }
    for i in 0..10 {
        // Java .class file magic (0xCAFEBABE, major version 65 = JDK 21) -> must NOT false-positive as Mach-O Fat.
        let mut java = vec![0xCA, 0xFE, 0xBA, 0xBE, 0x00, 0x00, 0x00, 65];
        java.extend_from_slice(&[0u8; 64]);
        clean_samples.push((format!("CleanApp{i}.class"), java));
    }
    for i in 0..10 {
        let z = make_zip_bytes(&[("readme.txt", b"Clean archive payload for Aegis benchmark")])?;
        clean_samples.push((format!("clean_archive_{i}.zip"), z));
    }

    let mut threat_samples: Vec<(String, Vec<u8>)> = Vec::new();
    let eicar = eicar_bytes();
    threat_samples.push(("eicar_direct.com".to_string(), eicar.clone()));
    threat_samples.push((
        "eicar_prefixed.txt".to_string(),
        [b"prefix ".as_slice(), eicar.as_slice()].concat(),
    ));
    let zip_d1 = make_zip_bytes(&[("eicar.com", &eicar)])?;
    threat_samples.push(("eicar_zip_depth1.zip".to_string(), zip_d1.clone()));
    let zip_d2 = make_zip_bytes(&[("inner.zip", &zip_d1)])?;
    let zip_d3 = make_zip_bytes(&[("outer.zip", &zip_d2)])?;
    threat_samples.push(("eicar_zip_depth3.zip".to_string(), zip_d3));

    // Obfuscated UTF-16LE PowerShell payloads carrying EICAR or cradles
    let ps_eicar_utf16: Vec<u8> = String::from_utf8_lossy(&eicar)
        .encode_utf16()
        .flat_map(u16::to_le_bytes)
        .collect();
    let ps_eicar_b64 = base64::engine::general_purpose::STANDARD.encode(&ps_eicar_utf16);
    for i in 0..4 {
        let script = format!("powershell.exe -NoP -W Hidden -EncodedCommand {ps_eicar_b64}");
        threat_samples.push((format!("obf_ps_eicar_{i}.ps1"), script.into_bytes()));
    }

    // W+X high-entropy packed ELF64 binaries
    for i in 0..6 {
        let rand_code = rng.fill_high_entropy(4096);
        threat_samples.push((
            format!("packed_wx_elf_{i}.bin"),
            build_synthetic_elf64(true, &rand_code),
        ));
    }

    // Corrupt/truncated ELF & PE headers
    for i in 0..2 {
        threat_samples.push((
            format!("corrupt_elf_{i}.bin"),
            b"\x7fELF\x02\x01\x01\x00bad".to_vec(),
        ));
    }

    // Layer 1 blocklisted samples
    threat_samples.extend(blocklisted_samples);

    let mut clean_tn = 0usize;
    let mut clean_fp = 0usize;
    for (name, data) in &clean_samples {
        let rep = engine.scan_bytes(name, data)?;
        if rep.verdict == Verdict::Clean {
            clean_tn += 1;
        } else {
            clean_fp += 1;
            eprintln!(
                "FALSE POSITIVE: {name} -> {:?} (score={})",
                rep.verdict, rep.score
            );
        }
    }

    let mut threat_tp = 0usize;
    let mut threat_malicious = 0usize;
    let mut threat_fn = 0usize;
    for (name, data) in &threat_samples {
        let rep = engine.scan_bytes(name, data)?;
        if rep.verdict != Verdict::Clean {
            threat_tp += 1;
            if rep.verdict == Verdict::Malicious {
                threat_malicious += 1;
            }
        } else {
            threat_fn += 1;
            eprintln!("FALSE NEGATIVE: {name} -> Clean");
        }
    }

    let fpr_pct = (clean_fp as f64 / clean_samples.len() as f64) * 100.0;
    let tpr_pct = (threat_tp as f64 / threat_samples.len() as f64) * 100.0;
    let (rss_kib, hwm_kib) = read_linux_rss_kib();

    let output = serde_json::json!({
        "aegis_version": av_core::CORE_API_VERSION,
        "rules_loaded": rules_loaded,
        "throughput_mb_s": {
            "single_pass_hash_entropy_16m": (hash_mbps * 10.0).round() / 10.0,
            "full_pipeline_1m_single_thread": (scan_mbps * 10.0).round() / 10.0,
            "parallel_directory_100x100k_cold": (cold_mbps * 10.0).round() / 10.0,
            "parallel_directory_100x100k_cached": (warm_mbps * 10.0).round() / 10.0,
        },
        "latency_us": {
            "scan_bytes_1m_p50": percentile_us(&byte_latencies_us, 0.50),
            "scan_bytes_1m_p95": percentile_us(&byte_latencies_us, 0.95),
            "scan_bytes_1m_p99": percentile_us(&byte_latencies_us, 0.99),
            "scan_file_64k_cold_p50": percentile_us(&cold_file_us, 0.50),
            "scan_file_64k_cold_p95": percentile_us(&cold_file_us, 0.95),
            "scan_file_64k_cold_p99": percentile_us(&cold_file_us, 0.99),
            "scan_file_64k_cached_p50": percentile_us(&warm_file_us, 0.50),
            "scan_file_64k_cached_p95": percentile_us(&warm_file_us, 0.95),
            "scan_file_64k_cached_p99": percentile_us(&warm_file_us, 0.99),
        },
        "memory_mib": {
            "rss_current": rss_kib.map(|k| ((k as f64 / 1024.0) * 10.0).round() / 10.0),
            "rss_peak_vmhwm": hwm_kib.map(|k| ((k as f64 / 1024.0) * 10.0).round() / 10.0),
        },
        "directory_scan_counts": {
            "cold_files": cold_summary.files_scanned,
            "warm_files": warm_summary.files_scanned,
            "cache_hits": cache.stats().hits,
        },
        "corpus_evaluation": {
            "clean_total": clean_samples.len(),
            "clean_true_negative": clean_tn,
            "clean_false_positive": clean_fp,
            "false_positive_rate_pct": (fpr_pct * 100.0).round() / 100.0,
            "threat_total": threat_samples.len(),
            "threat_detected": threat_tp,
            "threat_malicious": threat_malicious,
            "threat_false_negative": threat_fn,
            "true_positive_rate_pct": (tpr_pct * 100.0).round() / 100.0,
        }
    });

    println!("{}", serde_json::to_string_pretty(&output)?);
    Ok(())
}
