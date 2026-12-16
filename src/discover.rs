use std::collections::BTreeSet;
use std::path::PathBuf;

use chrono::Local;

use crate::model::{
    DiscoverReport, DiscoveredInterface, DiscoveredProxy, DiscoveredSshHost, DiscoveredVpnPeer,
    MeshPeerConfig,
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
    let vpn_peers = discover_vpn_peers(&interfaces);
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
        vpn_peers,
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

    for vp in &report.vpn_peers {
        if seen_hosts.insert(vp.ip.clone()) {
            peers.push(MeshPeerConfig {
                name: vp.name.clone(),
                host: vp.ip.clone(),
                tcp_port: None,
                role: Some(format!("{}-peer", vp.kind)),
            });
        }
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

/// Normalize a discovered proxy endpoint to `host:port` for TCP probing.
pub fn extract_proxy_host_port(endpoint: &str) -> Option<String> {
    let stripped = endpoint
        .strip_prefix("http://")
        .or_else(|| endpoint.strip_prefix("https://"))
        .or_else(|| endpoint.strip_prefix("socks5://"))
        .or_else(|| endpoint.strip_prefix("socks5h://"))
        .unwrap_or(endpoint);
    let host_port = stripped.split('/').next().unwrap_or(stripped).trim();
    if host_port.contains(':') {
        Some(host_port.to_string())
    } else {
        None
    }
}

fn discover_vpn_peers(interfaces: &[DiscoveredInterface]) -> Vec<DiscoveredVpnPeer> {
    let mut peers = Vec::new();
    let mut seen = BTreeSet::new();
    let own_ips: BTreeSet<String> = interfaces
        .iter()
        .flat_map(|i| i.ips.iter().cloned())
        .collect();

    // 1. WireGuard peers (via `wg show all dump` or `sudo -n wg show all dump`, fallback to `ip route` on Linux)
    let wg_dump = run_cmd("wg", &["show", "all", "dump"])
        .filter(|r| r.success && !r.stdout.is_empty())
        .or_else(|| {
            run_cmd("sudo", &["-n", "wg", "show", "all", "dump"])
                .filter(|r| r.success && !r.stdout.is_empty())
        });

    if let Some(res) = wg_dump {
        for peer in parse_wg_dump(&res.stdout, &own_ips) {
            if seen.insert(peer.ip.clone()) {
                peers.push(peer);
            }
        }
    } else if cfg!(target_os = "linux") {
        // Fallback without root: inspect routes on wg* interfaces
        for iface in interfaces.iter().filter(|i| i.name.starts_with("wg")) {
            if let Some(res) = run_cmd("ip", &["-4", "route", "show", "dev", &iface.name]) {
                for line in res.stdout.lines() {
                    if let Some(dest) = line.split_whitespace().next() {
                        if let Some(ip) = infer_peer_ip_from_route(dest, &own_ips) {
                            if seen.insert(ip.clone()) {
                                peers.push(DiscoveredVpnPeer {
                                    kind: "wireguard".into(),
                                    interface: iface.name.clone(),
                                    name: format!("{}-peer", iface.name),
                                    ip,
                                });
                            }
                        }
                    }
                }
            }
        }
    }

    // 2. Tailscale peers (if tailscale CLI is installed & running)
    if let Some(res) = run_cmd("tailscale", &["status", "--json"]) {
        if res.success && !res.stdout.is_empty() {
            for peer in parse_tailscale_status_json(&res.stdout, &own_ips) {
                if seen.insert(peer.ip.clone()) {
                    peers.push(peer);
                }
            }
        }
    }

    peers
}

pub fn parse_wg_dump(stdout: &str, own_ips: &BTreeSet<String>) -> Vec<DiscoveredVpnPeer> {
    let mut peers = Vec::new();
    for line in stdout.lines() {
        let cols: Vec<&str> = line.split('\t').collect();
        // Peer lines in `wg show all dump` have 9 columns:
        // iface, pubkey, psk, endpoint, allowed-ips, latest-handshake, rx, tx, keepalive
        if cols.len() >= 9 {
            let iface = cols[0];
            let allowed_ips = cols[4];
            let latest_handshake = cols[5].trim();
            // Skip standby/unused WireGuard peers that have never completed a handshake
            if latest_handshake == "0" || latest_handshake.is_empty() {
                continue;
            }
            for cidr in allowed_ips.split(',') {
                let cidr = cidr.trim();
                if let Some(ip) = infer_peer_ip_from_route(cidr, own_ips) {
                    peers.push(DiscoveredVpnPeer {
                        kind: "wireguard".into(),
                        interface: iface.to_string(),
                        name: format!("{}-peer", iface),
                        ip,
                    });
                    break;
                }
            }
        }
    }
    peers
}

fn infer_peer_ip_from_route(cidr: &str, own_ips: &BTreeSet<String>) -> Option<String> {
    if cidr == "0.0.0.0/0" || cidr == "::/0" || cidr.contains(':') {
        return None;
    }
    if let Some((net, prefix)) = cidr.split_once('/') {
        if prefix == "32" {
            if !own_ips.contains(net) {
                return Some(net.to_string());
            }
        } else if prefix == "24" {
            // Typical WireGuard /24 subnet: hub is usually .1
            let mut octets: Vec<&str> = net.split('.').collect();
            if octets.len() == 4 {
                octets[3] = "1";
                let candidate = octets.join(".");
                if !own_ips.contains(&candidate) {
                    return Some(candidate);
                }
            }
        }
    } else if !cidr.contains('/') && !own_ips.contains(cidr) {
        return Some(cidr.to_string());
    }
    None
}

fn parse_tailscale_status_json(
    stdout: &str,
    own_ips: &BTreeSet<String>,
) -> Vec<DiscoveredVpnPeer> {
    let Ok(val) = serde_json::from_str::<serde_json::Value>(stdout) else {
        return Vec::new();
    };
    let Some(peer_map) = val.get("Peer").and_then(|p| p.as_object()) else {
        return Vec::new();
    };

    let mut peers = Vec::new();
    for (_key, info) in peer_map {
        let online = info
            .get("Online")
            .and_then(|v| v.as_bool())
            .unwrap_or(false);
        if !online {
            continue;
        }
        let name = info
            .get("HostName")
            .and_then(|v| v.as_str())
            .unwrap_or("tailscale-peer")
            .to_string();
        if let Some(ip) = info
            .get("TailscaleIPs")
            .and_then(|v| v.as_array())
            .and_then(|arr| arr.first())
            .and_then(|v| v.as_str())
        {
            if !own_ips.contains(ip) {
                peers.push(DiscoveredVpnPeer {
                    kind: "tailscale".into(),
                    interface: "tailscale0".into(),
                    name,
                    ip: ip.to_string(),
                });
                if peers.len() >= 8 {
                    break;
                }
            }
        }
    }
    peers
}

fn is_tunnel_name(name: &str) -> bool {
    let lower = name.to_ascii_lowercase();
    lower.starts_with("wg")
        || lower.starts_with("utun")
        || lower.starts_with("tun")
        || lower.starts_with("tailscale")
        || lower.starts_with("zt")
        || lower.starts_with("ppp")
        || lower.contains("wireguard")
        || lower.contains("tailscale")
        || lower.contains("wintun")
        || lower.contains("vpn")
        || lower.contains("tap")
}

fn discover_interfaces() -> Vec<DiscoveredInterface> {
    if cfg!(target_os = "linux") {
        discover_interfaces_linux()
    } else if cfg!(target_os = "macos") {
        discover_interfaces_macos()
    } else if cfg!(target_os = "windows") {
        discover_interfaces_windows()
    } else {
        Vec::new()
    }
}

fn discover_interfaces_windows() -> Vec<DiscoveredInterface> {
    let Some(res) = run_cmd("ipconfig", &[]) else {
        return Vec::new();
    };
    let mut result = Vec::new();
    let mut current_name: Option<String> = None;
    let mut current_ips: Vec<String> = Vec::new();

    for line in res.stdout.lines() {
        let trimmed = line.trim();
        if trimmed.is_empty() {
            continue;
        }
        if !line.starts_with(' ') && !line.starts_with('\t') && trimmed.ends_with(':') {
            if let Some(name) = current_name.take() {
                if !current_ips.is_empty() {
                    result.push(DiscoveredInterface {
                        is_tunnel: is_tunnel_name(&name),
                        name,
                        ips: std::mem::take(&mut current_ips),
                    });
                }
            }
            current_name = Some(trimmed.trim_end_matches(':').to_string());
        } else if trimmed.contains("IPv4") || trimmed.contains("IPv6") {
            if let Some((_, val)) = trimmed.rsplit_once(':') {
                let ip = val
                    .trim()
                    .trim_end_matches("(Preferred)")
                    .trim_end_matches("(首选)")
                    .trim();
                let clean = ip.split('%').next().unwrap_or(ip);
                if !clean.is_empty()
                    && !clean.starts_with("127.")
                    && !clean.starts_with("fe80:")
                    && clean != "::1"
                {
                    current_ips.push(clean.to_string());
                }
            }
        }
    }

    if let Some(name) = current_name {
        if !current_ips.is_empty() {
            result.push(DiscoveredInterface {
                is_tunnel: is_tunnel_name(&name),
                name,
                ips: current_ips,
            });
        }
    }

    result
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
    } else if cfg!(target_os = "windows") {
        if let Some(res) = run_cmd("arp", &["-a"]) {
            for line in res.stdout.lines() {
                let parts: Vec<&str> = line.split_whitespace().collect();
                if parts.len() >= 3 {
                    let ip = parts[0];
                    if ip.chars().all(|c| c.is_ascii_digit() || c == '.')
                        && ip.split('.').count() == 4
                        && !ip.starts_with("224.")
                        && !ip.starts_with("239.")
                        && !ip.ends_with(".255")
                    {
                        ips.insert(ip.to_string());
                    }
                }
            }
        }
    }
    ips.into_iter().take(limit).collect()
}

/// Safely parse ~/.ssh/config (or %USERPROFILE%\.ssh\config on Windows) for non-secret host aliases, hostnames, and ports.
pub fn discover_ssh_config_hosts() -> Vec<DiscoveredSshHost> {
    let home = std::env::var_os("HOME").or_else(|| std::env::var_os("USERPROFILE"));
    let Some(home) = home else {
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

    #[test]
    fn test_parse_wg_dump_skips_inactive_peers() {
        let dump = concat!(
            "wg0\tpriv\tpub\t51820\toff\n",
            "wg0\tpeerA\t(none)\t1.2.3.4:51820\t10.66.0.0/24\t1797445000\t100\t200\t25\n",
            "wg-home\tpeerB\t(none)\t(none)\t10.77.0.2/32\t0\t0\t0\toff\n"
        );
        let own = BTreeSet::from(["10.66.0.2".to_string(), "10.77.0.1".to_string()]);
        let peers = parse_wg_dump(dump, &own);
        assert_eq!(peers.len(), 1);
        assert_eq!(peers[0].interface, "wg0");
        assert_eq!(peers[0].ip, "10.66.0.1");
    }
}
