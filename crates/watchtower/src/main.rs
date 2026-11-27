//! The generic watchtower daemon.
//!
//! `check` checks a configuration: each watch's extension, manifest and instance, and each
//! oracle provider's latest attestations and certificates. `run` watches the configured
//! contracts and answers their claims.

use std::path::PathBuf;
use std::process::ExitCode;

use clap::{Parser, Subcommand};
use watchtower::{check, config, run};

#[derive(Parser)]
#[command(version, about = "A generic watchtower for challenge-window contracts on Liquid")]
struct Cli {
    /// The config file; relative paths in it resolve against its directory.
    #[arg(long, default_value = "watchtower.toml")]
    config: PathBuf,
    /// The time checks are made at, in Unix seconds (default: now). For tests.
    #[arg(long, hide = true)]
    now: Option<u64>,
    #[command(subcommand)]
    cmd: Cmd,
}

#[derive(Subcommand)]
enum Cmd {
    /// Check the watches and oracle providers: extensions, manifests, instances, fee
    /// addresses, deadlines, and that the latest attestations are certified.
    Check,
    /// Watch the configured contracts, and answer their claims when the covenant
    /// agrees. Runs until stopped; its state is in the store, so it resumes where it left off.
    Run,
    /// Print the SHA-256 of an address's scriptPubKey: the value of a contract param such
    /// as WATCHTOWER_SCRIPT_HASH. Needs no config.
    ScriptHash { address: String },
}

fn main() -> ExitCode {
    let cli = Cli::parse();
    if let Cmd::ScriptHash { address } = &cli.cmd {
        return match config::script_hash(address) {
            Ok(h) => {
                println!("{h}");
                ExitCode::SUCCESS
            }
            Err(e) => {
                eprintln!("{e:#}");
                ExitCode::from(2)
            }
        };
    }
    let cfg = match config::Config::load(&cli.config) {
        Ok(cfg) => cfg,
        Err(e) => {
            eprintln!("{e:#}");
            return ExitCode::from(2);
        }
    };
    match cli.cmd {
        Cmd::Check => {
            let report = check::check(&cfg, cli.now.unwrap_or_else(run::now));
            for line in &report.lines {
                println!("{line}");
            }
            if report.failures == 0 {
                println!("all checks passed");
                ExitCode::SUCCESS
            } else {
                println!("{} check(s) failed", report.failures);
                ExitCode::FAILURE
            }
        }
        Cmd::Run => match run::run(&cfg) {
            Ok(()) => ExitCode::SUCCESS,
            Err(e) => {
                eprintln!("{e:#}");
                ExitCode::FAILURE
            }
        },
        Cmd::ScriptHash { .. } => unreachable!("handled before the config loads"),
    }
}
