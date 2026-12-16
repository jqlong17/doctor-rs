use std::net::{SocketAddr, TcpStream, ToSocketAddrs};
use std::process::Command;
use std::time::{Duration, Instant};

#[derive(Debug, Clone)]
pub struct CmdResult {
    pub success: bool,
    pub stdout: String,
    pub stderr: String,
}

/// Run an external command with LC_ALL=C to ensure consistent English output.
pub fn run_cmd(program: &str, args: &[&str]) -> Option<CmdResult> {
    let output = Command::new(program)
        .args(args)
        .env("LC_ALL", "C")
        .output()
        .ok()?;
    Some(CmdResult {
        success: output.status.success(),
        stdout: String::from_utf8_lossy(&output.stdout).trim().to_string(),
        stderr: String::from_utf8_lossy(&output.stderr).trim().to_string(),
    })
}

pub fn get_hostname() -> String {
    run_cmd("hostname", &[])
        .filter(|r| r.success && !r.stdout.is_empty())
        .map(|r| r.stdout)
        .unwrap_or_else(|| "unknown-host".to_string())
}

/// Ping a host once with a 2-second timeout and parse latency in milliseconds.
pub fn ping_host(host: &str) -> (bool, Option<f64>) {
    let args: Vec<&str> = if cfg!(target_os = "windows") {
        vec!["-n", "1", "-w", "2000", host]
    } else if cfg!(target_os = "macos") {
        vec!["-c", "1", "-W", "2000", host]
    } else {
        vec!["-c", "1", "-W", "2", host]
    };

    let Some(res) = run_cmd("ping", &args) else {
        return (false, None);
    };

    if !res.success {
        return (false, None);
    }

    let ms = parse_ping_ms(&res.stdout);
    (true, ms)
}

pub fn parse_ping_ms(stdout: &str) -> Option<f64> {
    for token in stdout.split_whitespace() {
        for prefix in ["time=", "time<", "时间=", "时间<"] {
            if let Some(val) = token.strip_prefix(prefix) {
                let clean = val.trim_end_matches("ms");
                if let Ok(parsed) = clean.parse::<f64>() {
                    return Some((parsed * 100.0).round() / 100.0);
                }
            }
        }
    }
    None
}

/// Check TCP reachability with a timeout and return latency in ms.
pub fn check_tcp(addr_str: &str, timeout_ms: u64) -> (bool, Option<f64>) {
    let start = Instant::now();
    let addrs: Vec<SocketAddr> = match addr_str.to_socket_addrs() {
        Ok(iter) => iter.collect(),
        Err(_) => return (false, None),
    };
    let timeout = Duration::from_millis(timeout_ms);
    for addr in addrs {
        if TcpStream::connect_timeout(&addr, timeout).is_ok() {
            let elapsed = start.elapsed().as_secs_f64() * 1000.0;
            return (true, Some((elapsed * 100.0).round() / 100.0));
        }
    }
    (false, None)
}

/// Try to auto-detect the default IPv4 gateway on Linux, macOS, or Windows.
pub fn detect_default_gateway() -> Option<String> {
    if cfg!(target_os = "linux") {
        let res = run_cmd("ip", &["route", "show", "default"])?;
        for line in res.stdout.lines() {
            let parts: Vec<&str> = line.split_whitespace().collect();
            if let Some(pos) = parts.iter().position(|&p| p == "via") {
                if let Some(gw) = parts.get(pos + 1) {
                    return Some((*gw).to_string());
                }
            }
        }
    } else if cfg!(target_os = "macos") {
        let res = run_cmd("route", &["-n", "get", "default"])?;
        for line in res.stdout.lines() {
            let trimmed = line.trim();
            if let Some(gw) = trimmed.strip_prefix("gateway:") {
                return Some(gw.trim().to_string());
            }
        }
    } else if cfg!(target_os = "windows") {
        if let Some(res) = run_cmd("route", &["print", "0.0.0.0"]) {
            for line in res.stdout.lines() {
                let parts: Vec<&str> = line.split_whitespace().collect();
                if parts.len() >= 3 && parts[0] == "0.0.0.0" && parts[1] == "0.0.0.0" {
                    let gw = parts[2];
                    if gw.chars().all(|c| c.is_ascii_digit() || c == '.') && gw != "0.0.0.0" {
                        return Some(gw.to_string());
                    }
                }
            }
        }
    }
    None
}

/// Read a small text file safely.
pub fn read_trimmed(path: &str) -> Option<String> {
    std::fs::read_to_string(path)
        .ok()
        .map(|s| s.trim().to_string())
        .filter(|s| !s.is_empty())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_parse_ping_ms_linux_macos_windows() {
        let linux_out = "64 bytes from 192.168.1.1: icmp_seq=1 ttl=64 time=0.910 ms";
        assert_eq!(parse_ping_ms(linux_out), Some(0.91));

        let mac_out = "64 bytes from 10.66.0.1: icmp_seq=0 ttl=64 time=10.908 ms";
        assert_eq!(parse_ping_ms(mac_out), Some(10.91));

        let win_en = "Reply from 192.168.1.1: bytes=32 time<1ms TTL=64";
        assert_eq!(parse_ping_ms(win_en), Some(1.0));

        let win_zh = "来自 10.66.0.1 的回复: 字节=32 时间=12ms TTL=64";
        assert_eq!(parse_ping_ms(win_zh), Some(12.0));
    }
}
