//! `av-cli`: Command-line interface for Aegis EDR on-demand scanning,
//! encrypted quarantine management, Layer 1 hash reputation, signed rule feeds,
//! and diagnostics.

mod commands;
mod error;

use std::process::ExitCode;

use clap::Parser;
use tracing::error;
use tracing_subscriber::EnvFilter;

use crate::commands::{
    Cli, Commands, EXIT_ERROR, run_diagnose, run_forensic, run_hash, run_quarantine, run_rules,
    run_scan, run_signer, run_telemetry,
};

fn main() -> ExitCode {
    let cli = Cli::parse();

    // Direct structured JSON logs to stderr so stdout remains clean for `--json` output.
    let filter = EnvFilter::try_from_default_env().unwrap_or_else(|_| EnvFilter::new("warn"));
    tracing_subscriber::fmt()
        .json()
        .with_writer(std::io::stderr)
        .with_env_filter(filter)
        .init();

    let result = match &cli.command {
        Commands::Scan(args) => run_scan(args, &cli.quarantine_dir, cli.json),
        Commands::Quarantine(args) => run_quarantine(args, &cli.quarantine_dir, cli.json),
        Commands::Hash(args) => run_hash(args, &cli.quarantine_dir, cli.json),
        Commands::Signer(args) => run_signer(args, &cli.quarantine_dir, cli.json),
        Commands::Rules(args) => run_rules(args, cli.json),
        Commands::Telemetry(args) => run_telemetry(args, &cli.quarantine_dir, cli.json),
        Commands::Forensic(args) => run_forensic(args, &cli.quarantine_dir, cli.json),
        Commands::Diagnose(args) => run_diagnose(args, &cli.quarantine_dir, cli.json),
    };

    match result {
        Ok(code) => ExitCode::from(code),
        Err(err) => {
            if cli.json {
                let payload = serde_json::json!({
                    "error": err.to_string(),
                });
                eprintln!("{payload}");
            } else {
                error!(error = %err, "command failed");
                eprintln!("Error: {err}");
            }
            ExitCode::from(EXIT_ERROR)
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn clap_parses_all_required_subcommands_and_json_flag() -> Result<(), clap::Error> {
        let scan = Cli::try_parse_from(["av-cli", "scan", "--json", "/tmp/sample"])?;
        assert!(scan.json);
        assert!(matches!(scan.command, Commands::Scan(_)));

        let list = Cli::try_parse_from(["av-cli", "quarantine", "list", "--json"])?;
        assert!(list.json);
        assert!(matches!(list.command, Commands::Quarantine(_)));

        let restore = Cli::try_parse_from([
            "av-cli",
            "--json",
            "quarantine",
            "restore",
            "1111-2222",
            "--force",
        ])?;
        assert!(restore.json);
        assert!(matches!(restore.command, Commands::Quarantine(_)));

        let hash_cmd = Cli::try_parse_from(["av-cli", "hash", "list", "--json"])?;
        assert!(hash_cmd.json);
        assert!(matches!(hash_cmd.command, Commands::Hash(_)));

        let rules_cmd = Cli::try_parse_from(["av-cli", "rules", "keygen", "--json"])?;
        assert!(rules_cmd.json);
        assert!(matches!(rules_cmd.command, Commands::Rules(_)));
        Ok(())
    }
}
