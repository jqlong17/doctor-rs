use std::fs;
use std::path::Path;

use anyhow::{Context, Result};
use chrono::Local;

use crate::model::{MeshConfig, MeshPeerConfig, MeshPeerResult, MeshReport, Severity};
use crate::util::{check_tcp, get_hostname, ping_host};

pub fn run_mesh(config_path: Option<&Path>, cli_peers: &[String]) -> Result<MeshReport> {
    let mut peers: Vec<MeshPeerConfig> = Vec::new();

    if let Some(path) = config_path {
        if path.exists() {
            let raw = fs::read_to_string(path)
                .with_context(|| format!("Failed to read mesh config: {}", path.display()))?;
            let cfg: MeshConfig = toml::from_str(&raw)
                .with_context(|| format!("Invalid TOML in {}", path.display()))?;
            peers.extend(cfg.peers);
        }
    }

    for spec in cli_peers {
        peers.push(parse_peer_spec(spec));
    }

    let mut results = Vec::with_capacity(peers.len());
    for peer in peers {
        let (ping_ok, ping_ms) = ping_host(&peer.host);
        let (tcp_ok, tcp_ms) = match peer.tcp_port {
            Some(port) => {
                let addr = format!("{}:{}", peer.host, port);
                let (ok, ms) = check_tcp(&addr, 2000);
                (Some(ok), ms)
            }
            None => (None, None),
        };

        let status = match (ping_ok, tcp_ok) {
            (true, Some(true)) | (true, None) => Severity::Ok,
            (true, Some(false)) | (false, Some(true)) => Severity::Warn,
            (false, Some(false)) | (false, None) => Severity::Fail,
        };

        results.push(MeshPeerResult {
            name: peer.name,
            host: peer.host,
            role: peer.role,
            ping_ok,
            ping_ms,
            tcp_port: peer.tcp_port,
            tcp_ok,
            tcp_ms,
            status,
        });
    }

    let reachable = results
        .iter()
        .filter(|r| r.status != Severity::Fail)
        .count();

    Ok(MeshReport {
        timestamp: Local::now().format("%Y-%m-%d %H:%M:%S %z").to_string(),
        hostname: get_hostname(),
        total: results.len(),
        reachable,
        results,
    })
}

/// Parse CLI spec: `name=host:port` or `name=host` or `host`
fn parse_peer_spec(spec: &str) -> MeshPeerConfig {
    let (name, rest) = match spec.split_once('=') {
        Some((n, r)) => (n.to_string(), r),
        None => (spec.to_string(), spec),
    };

    let (host, tcp_port) = match rest.rsplit_once(':') {
        Some((h, p)) if p.parse::<u16>().is_ok() => (h.to_string(), p.parse::<u16>().ok()),
        _ => (rest.to_string(), None),
    };

    MeshPeerConfig {
        name,
        host,
        tcp_port,
        role: None,
    }
}

pub fn write_sample_config(path: &Path) -> Result<()> {
    if let Some(parent) = path.parent() {
        fs::create_dir_all(parent)?;
    }

    let sample = r#"# doctor-rs multi-device mesh connectivity config
# Run with: doctor-rs mesh --config ~/.config/doctor-rs/mesh.toml

[[peers]]
name = "router-gw"
host = "192.168.1.1"
role = "gateway"

[[peers]]
name = "cloud-hub"
host = "10.66.0.1"
tcp_port = 22
role = "wireguard-hub"

[[peers]]
name = "home-server"
host = "10.66.0.2"
tcp_port = 22
role = "linux-server"
"#;

    fs::write(path, sample)?;
    Ok(())
}
