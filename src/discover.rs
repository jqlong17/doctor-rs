use std::collections::BTreeSet;
use std::path::PathBuf;

use chrono::Local;

use crate::model::{
    DiscoverReport, DiscoveredInterface, DiscoveredProxy, DiscoveredSshHost, MeshPeerConfig,
};
use crate::util::{check_tcp, detect_default_gateway, get_hostname, run_cmd};

pub fn run_discover() -> DiscoverReport {
    let gateway = detect_default_gateway();
    let interfaces = discover_interfaces();
    let vpn_tunnels = interfaces
        .iter()
        .filter(|i| i.is_tunnel)
        .map(|i| format!("{} ({})", i.name, i.ips.join(", ")))
        .collect();
    let lan_neighbors = discover_lan_neighbors(12);
    let ssh_hosts = discover_ssh_config_hosts();
    let local_proxies = discover_local_proxies();

    DiscoverReport {
        tool: "doctor-rs".into(),
        version: env!("CARGO_PKG_VERSION").into(),
        timestamp: Local::now().format("%Y-%m-%d %H:%M:%S %z").to_string(),
        hostname: get_hostname(),
        os: std::env::consts::OS.into(),
        arch: std::env::consts::ARCH.into(),
        default_gateway: gateway,
        interfaces,
        vpn_tunnels,
        lan_neighbors,
        ssh_hosts,
        local_proxies,
    }
}

/// Convert discovered topology into ready-to-use mesh peers without any hardcoded assumptions.
pub fn peers_from_discovery(report: &DiscoverReport) -> Vec<MeshPeerConfig> {
    let mut peers = Vec::new();
    let mut seen_hosts = BTreeSet::new();

    if let Some(gw) = &report.default_gateway {
        seen_hosts.insert(gw.clone());
        peers.push(MeshPeerConfig {
            name: "default-gateway".into(),
            host: gw.clone(),
            tcp_port: None,
            role: Some("gateway".into()),
        });
    }

    for ssh in &report.ssh_hosts {
        let host = ssh.hostname.clone().unwrap_or_else(|| ssh.alias.clone());
        if seen_hosts.insert(host.clone()) {
            peers.push(MeshPeerConfig {
                name: ssh.alias.clone(),
                host,
                tcp_port: Some(ssh.port.unwrap_or(22)),
                role: Some("ssh-peer".into()),
            });
        }
    }

    peers
}

fn is_tunnel_name(name: &str) -> bool {
    name.starts_with("wg")
        || name.starts_with("utun")
        || name.starts_with("tun")
        || name.starts_with("tailscale")
        || name.starts_with("zt")
        || name.starts_with("ppp")
}

fn discover_interfaces() -> Vec<DiscoveredInterface> {
    if cfg!(target_os = "linux") {
        discover_interfaces_linux()
    } else if cfg!(target_os = "macos") {
        discover_interfaces_macos()
    } else {
        Vec::new()
    }
}

fn discover_interfaces_linux() -> Vec<DiscoveredInterface> {
    let Some(res) = run_cmd("ip", &["-o", "addr", "show"]) else {
        return Vec::new();
    };

    let mut map: std::collections::BTreeMap<String, Vec<String>> = std::collections::BTreeMap::new();
    for line in res.stdout.lines() {
        let parts: Vec<&str> = line.split_whitespace().collect();
        if parts.len() < 4 {
            continue;
        }
        let iface = parts[1].to_string();
        if iface == "lo" {
            continue;
        }
        let family = parts[2];
        let cidr = parts[3];
        if (family == "inet" || family == "inet6") && !cidr.starts_with("fe80:") {
            let ip = cidr.split('/').next().unwrap_or(cidr).to_string();
            map.entry(iface).or_default().push(ip);
        }
    }

    map.into_iter()
        .map(|(name, ips)| DiscoveredInterface {
            is_tunnel: is_tunnel_name(&name),
            name,
            ips,
        })
        .collect()
}

fn discover_interfaces_macos() -> Vec<DiscoveredInterface> {
    let Some(res) = run_cmd("ifconfig", &[]) else {
        return Vec::new();
    };

    let mut result = Vec::new();
    let mut current_name: Option<String> = None;
    let mut current_ips: Vec<String> = Vec::new();

    for line in res.stdout.lines() {
        if !line.starts_with('\t') && !line.starts_with(' ') {
            if let Some(name) = current_name.take() {
                if name != "lo0" && !current_ips.is_empty() {
                    result.push(DiscoveredInterface {
                        is_tunnel: is_tunnel_name(&name),
                        name,
                        ips: std::mem::take(&mut current_ips),
                    });
                } else {
                    current_ips.clear();
                }
            }
            if let Some((iface, _)) = line.split_once(':') {
                current_name = Some(iface.trim().to_string());
            }
        } else {
            let trimmed = line.trim();
            if let Some(rest) = trimmed.strip_prefix("inet ") {
                if let Some(ip) = rest.split_whitespace().next() {
                    if !ip.starts_with("127.") {
                        current_ips.push(ip.to_string());
                    }
                }
            } else if let Some(rest) = trimmed.strip_prefix("inet6 ") {
                if let Some(ip) = rest.split_whitespace().next() {
                    let clean = ip.split('%').next().unwrap_or(ip);
                    if !clean.starts_with("fe80:") && clean != "::1" {
                        current_ips.push(clean.to_string());
                    }
                }
            }
        }
    }

    if let Some(name) = current_name {
        if name != "lo0" && !current_ips.is_empty() {
            result.push(DiscoveredInterface {
                is_tunnel: is_tunnel_name(&name),
                name,
                ips: current_ips,
            });
        }
    }

    result
}

fn discover_lan_neighbors(limit: usize) -> Vec<String> {
    let mut ips = BTreeSet::new();
    if cfg!(target_os = "linux") {
        if let Some(res) = run_cmd("ip", &["-4", "neigh", "show"]) {
            for line in res.stdout.lines() {
                if line.contains("REACHABLE") || line.contains("STALE") || line.contains("DELAY") {
                    if let Some(ip) = line.split_whitespace().next() {
                        ips.insert(ip.to_string());
                    }
                }
            }
        }
    } else if cfg!(target_os = "macos") {
        if let Some(res) = run_cmd("arp", &["-an"]) {
            for line in res.stdout.lines() {
                if line.contains("(incomplete)") || line.contains("ff:ff:ff:ff:ff:ff") {
                    continue;
                }
                if let (Some(start), Some(end)) = (line.find('('), line.find(')')) {
                    if end > start + 1 {
                        let ip = &line[start + 1..end];
                        if !ip.starts_with("224.") && !ip.starts_with("239.") && !ip.ends_with(".255") {
                            ips.insert(ip.to_string());
                        }
                    }
                }
            }
        }
    }
    ips.into_iter().take(limit).collect()
}

/// Safely parse ~/.ssh/config for non-secret host aliases, hostnames, and ports.
pub fn discover_ssh_config_hosts() -> Vec<DiscoveredSshHost> {
    let Some(home) = std::env::var_os("HOME") else {
        return Vec::new();
    };
    let path = PathBuf::from(home).join(".ssh").join("config");
    let Ok(content) = std::fs::read_to_string(path) else {
        return Vec::new();
    };
    parse_ssh_config(&content)
}

pub fn parse_ssh_config(content: &str) -> Vec<DiscoveredSshHost> {
    let mut hosts = Vec::new();
    let mut current: Option<DiscoveredSshHost> = None;

    for raw_line in content.lines() {
        let line = raw_line.split('#').next().unwrap_or("").trim();
        if line.is_empty() {
            continue;
        }
        let mut parts = line.split_whitespace();
        let Some(key) = parts.next() else { continue };
        let val = parts.collect::<Vec<_>>().join(" ");
        if val.is_empty() {
            continue;
        }

        match key.to_ascii_lowercase().as_str() {
            "host" => {
                if let Some(prev) = current.take() {
                    hosts.push(prev);
                }
                // Skip wildcard patterns like "Host *"
                if !val.contains('*') && !val.contains('?') {
                    let first_alias = val.split_whitespace().next().unwrap_or(&val).to_string();
                    current = Some(DiscoveredSshHost {
                        alias: first_alias,
                        hostname: None,
                        port: None,
                    });
                }
            }
            "hostname" => {
                if let Some(h) = current.as_mut() {
                    h.hostname = Some(val);
                }
            }
            "port" => {
                if let Some(h) = current.as_mut() {
                    h.port = val.parse::<u16>().ok();
                }
            }
            _ => {}
        }
    }

    if let Some(last) = current {
        hosts.push(last);
    }

    hosts
}

fn discover_local_proxies() -> Vec<DiscoveredProxy> {
    let mut proxies = Vec::new();
    let mut seen = BTreeSet::new();

    for env_key in ["HTTPS_PROXY", "https_proxy", "HTTP_PROXY", "http_proxy", "ALL_PROXY"] {
        if let Ok(val) = std::env::var(env_key) {
            if !val.is_empty() && seen.insert(val.clone()) {
                proxies.push(DiscoveredProxy {
                    source: format!("env:{}", env_key),
                    endpoint: val,
                    reachable: true,
                });
            }
        }
    }

    let common_ports = [7897u16, 7890, 1080, 10808, 10809, 8118];
    for port in common_ports {
        let addr = format!("127.0.0.1:{}", port);
        if seen.contains(&addr) {
            continue;
        }
        let (ok, _) = check_tcp(&addr, 120);
        if ok {
            seen.insert(addr.clone());
            proxies.push(DiscoveredProxy {
                source: "local-port-probe".into(),
                endpoint: addr,
                reachable: true,
            });
        }
    }

    proxies
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_parse_ssh_config() {
        let sample = r#"
Host *
    ServerAliveInterval 60

Host node-a
    HostName 10.0.0.2
    Port 2222

Host node-b
    HostName 192.168.10.5
"#;
        let hosts = parse_ssh_config(sample);
        assert_eq!(hosts.len(), 2);
        assert_eq!(hosts[0].alias, "node-a");
        assert_eq!(hosts[0].hostname.as_deref(), Some("10.0.0.2"));
        assert_eq!(hosts[0].port, Some(2222));
        assert_eq!(hosts[1].alias, "node-b");
        assert_eq!(hosts[1].port, None);
    }
}
