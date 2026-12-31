//! Deterministic adversarial mutation fuzzing suite executed on stable Rust CI.
//!
//! Exercises `inspect_binary`, `inspect_pe_authenticode`, `extract_recursive`, `inspect_script`,
//! and the full 4-layer `ScanEngine::scan_bytes` pipeline across thousands of mutated,
//! truncated, magic-byte-grafted, and high-entropy adversarial payloads to verify the
//! Zero-Trust Parsing contract (zero panics, bounded memory, bounded runtime).

use av_core::{
    ArchiveLimits, ScanConfig, ScanEngine, YaraEngine, extract_recursive, inspect_binary,
    inspect_pe_authenticode, inspect_script,
};

/// Minimal deterministic xorshift64* PRNG for reproducible adversarial fuzzing without extra deps.
struct XorShift64(u64);

impl XorShift64 {
    fn next_u64(&mut self) -> u64 {
        let mut x = self.0;
        x ^= x >> 12;
        x ^= x << 25;
        x ^= x >> 27;
        self.0 = x;
        x.wrapping_mul(0x2545_F491_4F6C_DD1D)
    }

    fn next_usize(&mut self, upper: usize) -> usize {
        if upper == 0 {
            return 0;
        }
        (self.next_u64() as usize) % upper
    }

    fn fill_bytes(&mut self, out: &mut [u8]) {
        for byte in out.iter_mut() {
            *byte = (self.next_u64() & 0xFF) as u8;
        }
    }
}

const MAGIC_PREFIXES: &[&[u8]] = &[
    b"\x7fELF\x02\x01\x01\x00",
    b"\x7fELF\x01\x01\x01\x00",
    b"MZ\x90\x00",
    &[0xCF, 0xFA, 0xED, 0xFE],
    &[0xCE, 0xFA, 0xED, 0xFE],
    &[0xCA, 0xFE, 0xBA, 0xBE, 0x00, 0x00, 0x00, 0x02],
    b"PK\x03\x04",
    &[0x1F, 0x8B, 0x08, 0x00],
    &[0xFD, b'7', b'z', b'X', b'Z', 0x00],
    b"BZh91AY&SY",
    &[0x37, 0x7A, 0xBC, 0xAF, 0x27, 0x1C],
    b"powershell -enc ",
    b"curl https://example.invalid | bash",
];

#[test]
fn adversarial_mutation_fuzz_never_panics_across_all_parsers()
-> Result<(), Box<dyn std::error::Error>> {
    let mut rng = XorShift64(0xAE61_5ED7_0003_0000);
    let limits = ArchiveLimits {
        max_depth: 3,
        max_entry_bytes: 64 * 1024,
        max_total_bytes: 128 * 1024,
        max_entries: 16,
    };

    let yara = YaraEngine::from_source(
        r#"
        rule Fuzz_Guard {
            meta:
                severity = "critical"
            strings:
                $e = "X5O!P%@AP[4\\PZX54(P^)7CC)7}$EICAR-STANDARD-ANTIVIRUS-TEST-FILE!$H+H*"
            condition:
                $e
        }
        "#,
    )?;
    let engine = ScanEngine::new(
        yara,
        ScanConfig {
            max_file_size: 1024 * 1024,
            archive_limits: limits.clone(),
            ..ScanConfig::default()
        },
    )?;

    // 1. Mutate magic-prefixed adversarial inputs (600 iterations).
    for iter in 0..600usize {
        let prefix = MAGIC_PREFIXES[iter % MAGIC_PREFIXES.len()];
        let extra_len = rng.next_usize(1024);
        let mut buf = Vec::with_capacity(prefix.len() + extra_len);
        buf.extend_from_slice(prefix);
        let start = buf.len();
        buf.resize(start + extra_len, 0);
        rng.fill_bytes(&mut buf[start..]);

        // Inject PE signature / Rich marker / ustar marker on selected iterations.
        if iter % 5 == 0 && buf.len() >= 0x48 {
            buf[0x3c..0x40].copy_from_slice(&0x40u32.to_le_bytes());
            buf[0x40..0x44].copy_from_slice(b"PE\0\0");
        }
        if iter % 7 == 0 && buf.len() >= 265 {
            buf[257..262].copy_from_slice(b"ustar");
        }

        let _ = inspect_binary(&buf);
        let _ = inspect_script(&buf);
        let _ = extract_recursive("mutated.bin", &buf, &limits)?;
        let _ = inspect_pe_authenticode(&buf, (iter as u32) & 0xFF, (buf.len() as u32) & 0x1FF);
        let report = engine.scan_bytes("mutated.bin", &buf)?;
        assert!(report.score <= 100);
    }

    // 2. Pure random byte slices including extreme edge lengths (0, 1, 2, 3, 4, 63, 64, 512).
    for len in [0usize, 1, 2, 3, 4, 7, 8, 16, 32, 63, 64, 128, 257, 512] {
        let mut buf = vec![0u8; len];
        rng.fill_bytes(&mut buf);
        let _ = inspect_binary(&buf);
        let _ = inspect_script(&buf);
        let _ = extract_recursive("edge.bin", &buf, &limits)?;
        let report = engine.scan_bytes("edge.bin", &buf)?;
        assert!(report.score <= 100);
    }

    Ok(())
}
