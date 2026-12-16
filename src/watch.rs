use std::fs::{self, OpenOptions};
use std::io::Write;
use std::path::{Path, PathBuf};
use std::thread;
use std::time::Duration;

use anyhow::Result;
use chrono::Local;

use crate::discover::{extract_proxy_host_port, run_discover};
use crate::model::{Severity, TargetProbe, WatchEvent};
use crate::output::print_watch_event;
use crate::util::{check_tcp, detect_default_gateway, ping_host, run_cmd};

pub struct WatchOptions {
    pub interval_secs: u64,
    pub max_log_mb: u64,
    pub gateway: Option<String>,
    pub peers: Vec<String>,
    pub proxy: Option<String>,
    pub auto: bool,
    pub log_file: PathBuf,
    pub once: bool,
    pub json: bool,
}

pub fn run_watch(mut opts: WatchOptions) -> Result<()> {
    if opts.auto {
        let discovered = run_discover();
        if opts.gateway.is_none() {
            opts.gateway = discovered.default_gateway.clone();
        }
        if opts.peers.is_empty() {
            for vp in &discovered.vpn_peers {
                opts.peers.push(format!("{}={}", vp.name, vp.ip));
            }
        }
        if opts.proxy.is_none() {
            if let Some(p) = discovered.local_proxies.first() {
                opts.proxy = extract_proxy_host_port(&p.endpoint);
            }
        }
    }

    if let Some(parent) = opts.log_file.parent() {
        if !parent.as_os_str().is_empty() {
            fs::create_dir_all(parent)?;
        }
    }

    let max_bytes = opts.max_log_mb.max(1) * 1024 * 1024;

    loop {
        let ev = collect_watch_event(&opts);
        append_bounded_jsonl(&opts.log_file, &ev, max_bytes)?;
        print_watch_event(&ev, opts.json);

        if opts.once {
            break;
        }
        thread::sleep(Duration::from_secs(opts.interval_secs.max(5)));
    }

    Ok(())
}

fn collect_watch_event(opts: &WatchOptions) -> WatchEvent {
    let mut probes = Vec::new();

    let gw = opts.gateway.clone().or_else(detect_default_gateway);
    if let Some(gw_ip) = gw {
        let (ok, ms) = ping_host(&gw_ip);
        probes.push(TargetProbe {
            name: "gw".into(),
            target: gw_ip,
            ok,
            latency_ms: ms,
            detail: None,
        });
    }

    for peer in &opts.peers {
        let (name, host) = match peer.split_once('=') {
            Some((n, h)) => (n.to_string(), h.to_string()),
            None => (peer.clone(), peer.clone()),
        };
        let (ok, ms) = ping_host(&host);
        probes.push(TargetProbe {
            name,
            target: host,
            ok,
            latency_ms: ms,
            detail: None,
        });
    }

    if let Some(proxy_addr) = &opts.proxy {
        let (ok, ms) = check_tcp(proxy_addr, 1500);
        probes.push(TargetProbe {
            name: "proxy".into(),
            target: proxy_addr.clone(),
            ok,
            latency_ms: ms,
            detail: None,
        });
    }

    let wifi = current_wifi_status();
    let any_fail = probes.iter().any(|p| !p.ok) || wifi.as_deref() == Some("DISCONNECTED");

    let status = if any_fail {
        Severity::Warn
    } else {
        Severity::Ok
    };

    let attribution_clues = if any_fail {
        collect_attribution_clues()
    } else {
        Vec::new()
    };

    WatchEvent {
        timestamp: Local::now().format("%Y-%m-%d %H:%M:%S").to_string(),
        status,
        wifi,
        probes,
        attribution_clues,
    }
}

fn current_wifi_status() -> Option<String> {
    if cfg!(target_os = "linux") {
        let res = run_cmd(
            "nmcli",
            &["-t", "-f", "ACTIVE,SSID,SIGNAL", "dev", "wifi", "list", "--rescan", "no"],
        )?;
        for line in res.stdout.lines() {
            let parts: Vec<&str> = line.split(':').collect();
            if parts.len() >= 3 && parts[0] == "yes" {
                return Some(format!("{}({}%)", parts[1], parts[2]));
            }
        }
        return Some("DISCONNECTED".into());
    }
    None
}

/// When an outage happens, capture recent kernel / NetworkManager clues for root-cause attribution.
fn collect_attribution_clues() -> Vec<String> {
    let mut clues = Vec::new();
    if cfg!(target_os = "linux") {
        if let Some(res) = run_cmd(
            "journalctl",
            &[
                "-k",
                "-u",
                "NetworkManager",
                "--since",
                "3 minutes ago",
                "--no-pager",
            ],
        ) {
            for line in res.stdout.lines().rev() {
                if line.contains("Device error")
                    || line.contains("SW reset")
                    || line.contains("deauth")
                    || line.contains("disconnected")
                    || line.contains("timeout")
                    || line.contains("link is not ready")
                {
                    clues.push(line.to_string());
                    if clues.len() >= 3 {
                        break;
                    }
                }
            }
        }
    }
    clues
}

/// Append a JSONL line and enforce a strict max file size by retaining only the newest tail.
pub fn append_bounded_jsonl(path: &Path, ev: &WatchEvent, max_bytes: u64) -> Result<()> {
    let line = format!("{}\n", serde_json::to_string(ev)?);

    {
        let mut f = OpenOptions::new().create(true).append(true).open(path)?;
        f.write_all(line.as_bytes())?;
    }

    let meta = fs::metadata(path)?;
    if meta.len() > max_bytes {
        trim_file_to_recent_tail(path, max_bytes)?;
    }

    Ok(())
}

/// Keep the newest ~80% of `max_bytes`, aligned cleanly to a newline boundary.
fn trim_file_to_recent_tail(path: &Path, max_bytes: u64) -> Result<()> {
    let data = fs::read(path)?;
    let target_keep = ((max_bytes as f64) * 0.8) as usize;
    if data.len() <= target_keep {
        return Ok(());
    }

    let start_approx = data.len() - target_keep;
    let slice = &data[start_approx..];
    let aligned_slice = match slice.iter().position(|&b| b == b'\n') {
        Some(pos) if pos + 1 < slice.len() => &slice[pos + 1..],
        _ => slice,
    };

    let tmp_path = path.with_extension("log.tmp");
    fs::write(&tmp_path, aligned_slice)?;
    fs::rename(&tmp_path, path)?;
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_bounded_log_rotation() {
        let dir = std::env::temp_dir().join("doctor_rs_test_log");
        let _ = fs::create_dir_all(&dir);
        let path = dir.join("watch.jsonl");
        let _ = fs::remove_file(&path);

        let ev = WatchEvent {
            timestamp: "2026-12-17 03:00:00".into(),
            status: Severity::Ok,
            wifi: Some("TestWiFi(80%)".into()),
            probes: vec![],
            attribution_clues: vec![],
        };

        for _ in 0..30 {
            append_bounded_jsonl(&path, &ev, 500).unwrap();
        }

        let final_len = fs::metadata(&path).unwrap().len();
        assert!(final_len <= 500, "log size {} exceeded cap 500", final_len);

        let content = fs::read_to_string(&path).unwrap();
        for line in content.lines() {
            let parsed: serde_json::Value = serde_json::from_str(line).unwrap();
            assert_eq!(parsed["status"], "OK");
        }

        let _ = fs::remove_file(&path);
    }
}
