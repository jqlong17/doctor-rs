mod discover;
mod doctor;
mod mesh;
mod model;
mod output;
mod util;
mod watch;

use std::path::PathBuf;

use anyhow::Result;
use clap::{Parser, Subcommand};

use crate::discover::run_discover;
use crate::doctor::run_doctor;
use crate::mesh::{run_mesh, write_sample_config};
use crate::output::{print_discover_report, print_doctor_report, print_mesh_report};
use crate::watch::{WatchOptions, run_watch};

#[derive(Parser)]
#[command(
    name = "doctor-rs",
    version,
    about = "Zero-assumption, AI-native network & system pitfall diagnostic CLI"
)]
struct Cli {
    #[command(subcommand)]
    command: Commands,
}

#[derive(Subcommand)]
enum Commands {
    /// Auto-discover host network topology (interfaces, VPN peers, gateway, local proxies, ~/.ssh/config peers, LAN neighbors)
    Discover {
        /// Output structured JSON (ideal for host AI agents to inspect environment)
        #[arg(long)]
        json: bool,
    },

    /// Scan Linux/macOS system & network pitfalls (Wi-Fi powersave, lid sleep, iwlwifi, battery, journald)
    Doctor {
        /// Automatically apply safe remediations for detected pitfalls (Linux)
        #[arg(long)]
        fix: bool,

        /// Preview remediation commands without executing them (use with --fix)
        #[arg(long)]
        dry_run: bool,

        /// Output structured JSON (ideal for AI agents)
        #[arg(long)]
        json: bool,
    },

    /// Continuous black-box watcher with bounded log size and automatic outage attribution
    Watch {
        /// Auto-discover gateway, VPN peers, and local proxy (zero-config mode)
        #[arg(long)]
        auto: bool,

        /// Probe interval in seconds
        #[arg(long, default_value_t = 60)]
        interval: u64,

        /// Maximum log file size in MB (oldest entries are automatically trimmed)
        #[arg(long, default_value_t = 100)]
        max_log_mb: u64,

        /// Gateway IP to ping (auto-detected if omitted)
        #[arg(long)]
        gateway: Option<String>,

        /// Extra peer(s) to ping, e.g. --peer hub=10.0.0.1
        #[arg(long = "peer")]
        peers: Vec<String>,

        /// Local proxy TCP address to check, e.g. 127.0.0.1:7897
        #[arg(long)]
        proxy: Option<String>,

        /// Path to JSONL black-box log file
        #[arg(long, default_value = "doctor-watch.jsonl")]
        log_file: PathBuf,

        /// Run a single probe cycle and exit
        #[arg(long)]
        once: bool,

        /// Print JSON event output
        #[arg(long)]
        json: bool,
    },

    /// Diagnose connectivity across multiple devices (auto-discovers peers if none provided)
    Mesh {
        /// Path to mesh.toml configuration file
        #[arg(long)]
        config: Option<PathBuf>,

        /// Ad-hoc peer(s), e.g. --peer server=10.0.0.2:22
        #[arg(long = "peer")]
        peers: Vec<String>,

        /// Automatically include discovered gateway, VPN peers, & ~/.ssh/config peers
        #[arg(long)]
        auto: bool,

        /// Output structured JSON
        #[arg(long)]
        json: bool,
    },

    /// Generate a mesh.toml configuration file (use --auto to populate from local discovery)
    InitConfig {
        /// Target path for the generated config
        #[arg(long, default_value = "mesh.toml")]
        path: PathBuf,

        /// Auto-populate peers from local gateway, VPN peers & ~/.ssh/config discovery
        #[arg(long)]
        auto: bool,
    },
}

fn main() -> Result<()> {
    let cli = Cli::parse();

    match cli.command {
        Commands::Discover { json } => {
            let report = run_discover();
            print_discover_report(&report, json);
        }
        Commands::Doctor { fix, dry_run, json } => {
            let report = run_doctor(fix, dry_run);
            print_doctor_report(&report, json);
        }
        Commands::Watch {
            auto,
            interval,
            max_log_mb,
            gateway,
            peers,
            proxy,
            log_file,
            once,
            json,
        } => {
            run_watch(WatchOptions {
                interval_secs: interval,
                max_log_mb,
                gateway,
                peers,
                proxy,
                auto,
                log_file,
                once,
                json,
            })?;
        }
        Commands::Mesh {
            config,
            peers,
            auto,
            json,
        } => {
            let report = run_mesh(config.as_deref(), &peers, auto)?;
            print_mesh_report(&report, json);
        }
        Commands::InitConfig { path, auto } => {
            write_sample_config(&path, auto)?;
            println!("Generated mesh config at: {}", path.display());
        }
    }

    Ok(())
}
