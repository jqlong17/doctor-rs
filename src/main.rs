mod doctor;
mod mesh;
mod model;
mod output;
mod util;
mod watch;

use std::path::PathBuf;

use anyhow::Result;
use clap::{Parser, Subcommand};

use crate::doctor::run_doctor;
use crate::mesh::{run_mesh, write_sample_config};
use crate::output::{print_doctor_report, print_mesh_report};
use crate::watch::{WatchOptions, run_watch};

#[derive(Parser)]
#[command(
    name = "doctor-rs",
    version,
    about = "AI-native Linux/macOS home server network & system pitfall diagnostic CLI"
)]
struct Cli {
    #[command(subcommand)]
    command: Commands,
}

#[derive(Subcommand)]
enum Commands {
    /// Scan Linux/macOS system & network pitfalls (Wi-Fi powersave, lid sleep, iwlwifi, battery, journald)
    Doctor {
        /// Output structured JSON (ideal for AI agents)
        #[arg(long)]
        json: bool,
    },

    /// Continuous black-box watcher with bounded log size and automatic outage attribution
    Watch {
        /// Probe interval in seconds
        #[arg(long, default_value_t = 60)]
        interval: u64,

        /// Maximum log file size in MB (oldest entries are automatically trimmed)
        #[arg(long, default_value_t = 100)]
        max_log_mb: u64,

        /// Gateway IP to ping (auto-detected if omitted)
        #[arg(long)]
        gateway: Option<String>,

        /// Extra peer(s) to ping, e.g. --peer wg=10.66.0.1 --peer dns=223.5.5.5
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

    /// Diagnose connectivity across multiple devices (LAN / WireGuard / Cloud)
    Mesh {
        /// Path to mesh.toml configuration file
        #[arg(long)]
        config: Option<PathBuf>,

        /// Ad-hoc peer(s), e.g. --peer aliyun=10.66.0.1:22 --peer thinkpad=10.66.0.2:22
        #[arg(long = "peer")]
        peers: Vec<String>,

        /// Output structured JSON
        #[arg(long)]
        json: bool,
    },

    /// Generate a sample mesh.toml configuration file
    InitConfig {
        /// Target path for the generated config
        #[arg(long, default_value = "mesh.toml")]
        path: PathBuf,
    },
}

fn main() -> Result<()> {
    let cli = Cli::parse();

    match cli.command {
        Commands::Doctor { json } => {
            let report = run_doctor();
            print_doctor_report(&report, json);
        }
        Commands::Watch {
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
                log_file,
                once,
                json,
            })?;
        }
        Commands::Mesh {
            config,
            peers,
            json,
        } => {
            let report = run_mesh(config.as_deref(), &peers)?;
            print_mesh_report(&report, json);
        }
        Commands::InitConfig { path } => {
            write_sample_config(&path)?;
            println!("Generated sample mesh config at: {}", path.display());
        }
    }

    Ok(())
}
