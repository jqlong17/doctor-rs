use serde::{Deserialize, Serialize};

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "UPPERCASE")]
pub enum Severity {
    Ok,
    Warn,
    Fail,
    Skip,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct CheckItem {
    pub id: String,
    pub category: String,
    pub title: String,
    pub severity: Severity,
    pub summary: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub evidence: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub fix_hint: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct DoctorSummary {
    pub total: usize,
    pub ok: usize,
    pub warn: usize,
    pub fail: usize,
    pub skip: usize,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct FixActionResult {
    pub check_id: String,
    pub command: String,
    pub applied: bool,
    pub message: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct DoctorReport {
    pub tool: String,
    pub version: String,
    pub timestamp: String,
    pub hostname: String,
    pub os: String,
    pub arch: String,
    pub summary: DoctorSummary,
    pub checks: Vec<CheckItem>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub fix_results: Vec<FixActionResult>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct TargetProbe {
    pub name: String,
    pub target: String,
    pub ok: bool,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub latency_ms: Option<f64>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub detail: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct WatchEvent {
    pub timestamp: String,
    pub status: Severity,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub wifi: Option<String>,
    pub probes: Vec<TargetProbe>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub attribution_clues: Vec<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct MeshPeerConfig {
    pub name: String,
    pub host: String,
    #[serde(default)]
    pub tcp_port: Option<u16>,
    #[serde(default)]
    pub role: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct MeshConfig {
    #[serde(default)]
    pub peers: Vec<MeshPeerConfig>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct MeshPeerResult {
    pub name: String,
    pub host: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub role: Option<String>,
    pub ping_ok: bool,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub ping_ms: Option<f64>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub tcp_port: Option<u16>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub tcp_ok: Option<bool>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub tcp_ms: Option<f64>,
    pub status: Severity,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct MeshReport {
    pub timestamp: String,
    pub hostname: String,
    pub total: usize,
    pub reachable: usize,
    pub results: Vec<MeshPeerResult>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct DiscoveredInterface {
    pub name: String,
    pub ips: Vec<String>,
    pub is_tunnel: bool,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct DiscoveredSshHost {
    pub alias: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub hostname: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub port: Option<u16>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct DiscoveredProxy {
    pub source: String,
    pub endpoint: String,
    pub reachable: bool,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct DiscoveredVpnPeer {
    pub kind: String,
    pub interface: String,
    pub name: String,
    pub ip: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct DiscoverReport {
    pub tool: String,
    pub version: String,
    pub timestamp: String,
    pub hostname: String,
    pub os: String,
    pub arch: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub default_gateway: Option<String>,
    pub interfaces: Vec<DiscoveredInterface>,
    pub vpn_tunnels: Vec<String>,
    pub vpn_peers: Vec<DiscoveredVpnPeer>,
    pub lan_neighbors: Vec<String>,
    pub ssh_hosts: Vec<DiscoveredSshHost>,
    pub local_proxies: Vec<DiscoveredProxy>,
}
