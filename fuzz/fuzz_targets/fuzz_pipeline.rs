#![no_main]

use std::sync::OnceLock;

use av_core::{ArchiveLimits, ScanConfig, ScanEngine, YaraEngine};
use libfuzzer_sys::fuzz_target;

static ENGINE: OnceLock<ScanEngine> = OnceLock::new();

fn shared_engine() -> &'static ScanEngine {
    ENGINE.get_or_init(|| {
        let yara = YaraEngine::from_source(
            r#"
            rule Fuzz_EICAR {
                meta:
                    severity = "critical"
                strings:
                    $e = "X5O!P%@AP[4\\PZX54(P^)7CC)7}$EICAR-STANDARD-ANTIVIRUS-TEST-FILE!$H+H*"
                condition:
                    $e
            }
            "#,
        )
        .unwrap_or_else(|_| YaraEngine::empty());

        let cfg = ScanConfig {
            max_file_size: 1024 * 1024,
            archive_limits: ArchiveLimits {
                max_depth: 3,
                max_entry_bytes: 256 * 1024,
                max_total_bytes: 512 * 1024,
                max_entries: 32,
            },
            ..ScanConfig::default()
        };

        ScanEngine::new(yara, cfg).unwrap_or_else(|_| {
            // Fallback with default config (guaranteed valid).
            match ScanEngine::new(YaraEngine::empty(), ScanConfig::default()) {
                Ok(engine) => engine,
                Err(_) => std::process::abort(),
            }
        })
    })
}

fuzz_target!(|data: &[u8]| {
    let _ = shared_engine().scan_bytes("fuzz.sample", data);
});
