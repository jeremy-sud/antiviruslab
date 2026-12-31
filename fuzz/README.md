# Continuous Fuzzing (`cargo-fuzz`) — Aegis EDR

Aegis EDR treats every input byte stream as hostile (**Zero-Trust Parsing**). This directory
contains `libFuzzer` targets for `av-core` excluded from the main stable workspace so they
can be run continuously with nightly `cargo-fuzz` + sanitizers.

## Targets

- `fuzz_binary`: exercises `av_core::inspect_binary` across arbitrary `ELF`, `PE`, `Mach-O`, Rich Header, and Authenticode PKCS#7/X.509 inputs.
- `fuzz_archive`: exercises `av_core::extract_recursive` across `ZIP`, `TAR`, `GZIP`, `XZ`, `BZIP2`, and `7z` streams under strict Anti-DoS budgets.
- `fuzz_script`: exercises `av_core::inspect_script` (UTF-8/UTF-16LE Base64 de-obfuscation and script heuristics).
- `fuzz_pipeline`: exercises the complete 4-layer `av_core::ScanEngine::scan_bytes` pipeline end-to-end.

## Running locally

```bash
cargo install cargo-fuzz
cargo +nightly fuzz run fuzz_binary -- -max_total_time=60
cargo +nightly fuzz run fuzz_archive -- -max_total_time=60
cargo +nightly fuzz run fuzz_script -- -max_total_time=60
cargo +nightly fuzz run fuzz_pipeline -- -max_total_time=60
```

For stable Rust CI builds, deterministic mutation-based adversarial regression tests also run
automatically inside `crates/av-core/tests/adversarial_fuzz.rs` on every `cargo test --workspace`.
