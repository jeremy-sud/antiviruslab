#![no_main]

use av_core::{ArchiveLimits, extract_recursive};
use libfuzzer_sys::fuzz_target;

fuzz_target!(|data: &[u8]| {
    let limits = ArchiveLimits {
        max_depth: 3,
        max_entry_bytes: 256 * 1024,
        max_total_bytes: 512 * 1024,
        max_entries: 32,
    };
    let _ = extract_recursive("fuzz.archive", data, &limits);
});
