use chrono::Local;

use crate::model::{CheckItem, DoctorReport, DoctorSummary, FixActionResult, Severity};
use crate::util::{detect_default_gateway, get_hostname, ping_host, read_trimmed, run_cmd};

pub fn run_doctor(apply_fix: bool, dry_run: bool) -> DoctorReport {
    let initial_checks = collect_checks();
    let mut fix_results = Vec::new();

    if apply_fix && cfg!(target_os = "linux") {
        fix_results = apply_safe_linux_fixes(&initial_checks, dry_run);
    }

    // Re-scan after applying fixes so the report reflects the live post-fix state
    let checks = if apply_fix && !dry_run && !fix_results.is_empty() {
        collect_checks()
    } else {
        initial_checks
    };

    let summary = DoctorSummary {
        total: checks.len(),
        ok: checks.iter().filter(|c| c.severity == Severity::Ok).count(),
        warn: checks.iter().filter(|c| c.severity == Severity::Warn).count(),
        fail: checks.iter().filter(|c| c.severity == Severity::Fail).count(),
        skip: checks.iter().filter(|c| c.severity == Severity::Skip).count(),
    };

    DoctorReport {
        tool: "doctor-rs".to_string(),
        version: env!("CARGO_PKG_VERSION").to_string(),
        timestamp: Local::now().format("%Y-%m-%d %H:%M:%S %z").to_string(),
        hostname: get_hostname(),
        os: std::env::consts::OS.to_string(),
        arch: std::env::consts::ARCH.to_string(),
        summary,
        checks,
        fix_results,
    }
}

fn collect_checks() -> Vec<CheckItem> {
    let mut checks = Vec::new();

    // Cross-platform network baseline
    checks.push(check_default_gateway());
    checks.push(check_public_dns());

    if cfg!(target_os = "linux") {
        checks.push(check_linux_sleep_targets());
        checks.push(check_linux_lid_switch());
        checks.push(check_linux_wifi_powersave());
        checks.push(check_linux_iwlwifi_params());
        checks.push(check_linux_wifi_autoconnect());
        checks.push(check_linux_battery_health());
        checks.push(check_linux_wireguard_docker_forward());
        checks.push(check_linux_journald_limit());
        checks.push(check_linux_kernel_wifi_errors());
    } else if cfg!(target_os = "macos") {
        checks.push(check_macos_power_sleep());
        checks.push(check_macos_battery());
        checks.push(check_macos_wireguard());
    } else if cfg!(target_os = "windows") {
        checks.push(check_windows_power_plan());
        checks.push(check_windows_vpn_tunnels());
    }

    checks
}

fn run_privileged_shell(cmd: &str, dry_run: bool) -> (bool, String) {
    if dry_run {
        return (false, "dry-run (not executed)".to_string());
    }
    // Try direct bash first if already root, otherwise try passwordless sudo -n
    let is_root = run_cmd("id", &["-u"])
        .map(|r| r.stdout.trim() == "0")
        .unwrap_or(false);

    let res = if is_root {
        run_cmd("bash", &["-c", cmd])
    } else {
        run_cmd("sudo", &["-n", "bash", "-c", cmd])
    };

    match res {
        Some(r) if r.success => (true, "applied successfully".to_string()),
        Some(r) => {
            let err = if r.stderr.is_empty() {
                "command failed".to_string()
            } else {
                r.stderr
            };
            (false, format!("failed (try running with sudo): {}", err))
        }
        None => (false, "failed to invoke shell".to_string()),
    }
}

fn apply_safe_linux_fixes(checks: &[CheckItem], dry_run: bool) -> Vec<FixActionResult> {
    let mut results = Vec::new();

    for check in checks {
        if check.severity != Severity::Fail && check.severity != Severity::Warn {
            continue;
        }

        match check.id.as_str() {
            "linux.wifi_powersave" => {
                if let Some(iface) = find_wifi_iface_linux() {
                    let cmd = format!(
                        "iw dev {} set power_save off && mkdir -p /etc/NetworkManager/conf.d && printf '[connection]\\nwifi.powersave = 2\\n' > /etc/NetworkManager/conf.d/default-wifi-powersave-on.conf",
                        iface
                    );
                    let (applied, message) = run_privileged_shell(&cmd, dry_run);
                    results.push(FixActionResult {
                        check_id: check.id.clone(),
                        command: cmd,
                        applied,
                        message,
                    });
                }
            }
            "linux.sleep_targets" => {
                let cmd = "systemctl mask sleep.target suspend.target hibernate.target hybrid-sleep.target".to_string();
                let (applied, message) = run_privileged_shell(&cmd, dry_run);
                results.push(FixActionResult {
                    check_id: check.id.clone(),
                    command: cmd,
                    applied,
                    message,
                });
            }
            "linux.journald_cap" => {
                let cmd = "mkdir -p /etc/systemd/journald.conf.d && printf '[Journal]\\nStorage=persistent\\nSystemMaxUse=100M\\n' > /etc/systemd/journald.conf.d/99-size-limit.conf && systemctl restart systemd-journald && journalctl --vacuum-size=100M".to_string();
                let (applied, message) = run_privileged_shell(&cmd, dry_run);
                results.push(FixActionResult {
                    check_id: check.id.clone(),
                    command: cmd,
                    applied,
                    message,
                });
            }
            "linux.iwlwifi_params" => {
                let cmd = "printf 'options iwlwifi power_save=0 bt_coex_active=0\\noptions iwlmvm power_scheme=1\\n' > /etc/modprobe.d/99-iwlwifi-stable.conf".to_string();
                let (applied, mut message) = run_privileged_shell(&cmd, dry_run);
                if applied {
                    message.push_str(" (reboot required to activate new driver parameters)");
                }
                results.push(FixActionResult {
                    check_id: check.id.clone(),
                    command: cmd,
                    applied,
                    message,
                });
            }
            _ => {}
        }
    }

    results
}

fn check_default_gateway() -> CheckItem {
    match detect_default_gateway() {
        Some(gw) => {
            let (ok, ms) = ping_host(&gw);
            if ok {
                let lat = ms
                    .map(|v| format!("{:.2}ms", v))
                    .unwrap_or_else(|| "reachable".to_string());
                CheckItem {
                    id: "net.gateway".into(),
                    category: "network".into(),
                    title: "Default Gateway Reachability".into(),
                    severity: Severity::Ok,
                    summary: format!("Gateway {} is reachable ({})", gw, lat),
                    evidence: None,
                    fix_hint: None,
                }
            } else {
                CheckItem {
                    id: "net.gateway".into(),
                    category: "network".into(),
                    title: "Default Gateway Reachability".into(),
                    severity: Severity::Fail,
                    summary: format!("Gateway {} did not respond to ICMP ping", gw),
                    evidence: None,
                    fix_hint: Some("Check Wi-Fi/Ethernet link or router status.".into()),
                }
            }
        }
        None => CheckItem {
            id: "net.gateway".into(),
            category: "network".into(),
            title: "Default Gateway Reachability".into(),
            severity: Severity::Fail,
            summary: "No default IPv4 gateway found".into(),
            evidence: None,
            fix_hint: Some("Reconnect Wi-Fi or check DHCP lease.".into()),
        },
    }
}

fn check_public_dns() -> CheckItem {
    let probes = ["1.1.1.1", "8.8.8.8", "223.5.5.5"];
    for target in probes {
        let (ok, ms) = ping_host(target);
        if ok {
            let lat = ms
                .map(|v| format!("{:.2}ms", v))
                .unwrap_or_else(|| "reachable".to_string());
            return CheckItem {
                id: "net.wan".into(),
                category: "network".into(),
                title: "WAN Connectivity".into(),
                severity: Severity::Ok,
                summary: format!("Internet uplink reachable via {} ({})", target, lat),
                evidence: None,
                fix_hint: None,
            };
        }
    }

    CheckItem {
        id: "net.wan".into(),
        category: "network".into(),
        title: "WAN Connectivity".into(),
        severity: Severity::Warn,
        summary: "ICMP ping failed for all public probes (1.1.1.1, 8.8.8.8, 223.5.5.5)".into(),
        evidence: None,
        fix_hint: Some("Verify ISP uplink or ICMP firewall rules.".into()),
    }
}

// ==================== Linux Server Pitfall Checks ====================

fn check_linux_sleep_targets() -> CheckItem {
    let targets = [
        "sleep.target",
        "suspend.target",
        "hibernate.target",
        "hybrid-sleep.target",
    ];
    let mut unmasked = Vec::new();
    for t in targets {
        if let Some(res) = run_cmd("systemctl", &["is-enabled", t]) {
            let state = if res.stdout.is_empty() {
                res.stderr
            } else {
                res.stdout
            };
            if !state.contains("masked") {
                unmasked.push(format!("{}({})", t, state));
            }
        }
    }

    if unmasked.is_empty() {
        CheckItem {
            id: "linux.sleep_targets".into(),
            category: "power".into(),
            title: "Systemd Sleep/Suspend Targets".into(),
            severity: Severity::Ok,
            summary: "All sleep/suspend/hibernate targets are masked (24/7 safe)".into(),
            evidence: None,
            fix_hint: None,
        }
    } else {
        CheckItem {
            id: "linux.sleep_targets".into(),
            category: "power".into(),
            title: "Systemd Sleep/Suspend Targets".into(),
            severity: Severity::Warn,
            summary: format!("Unmasked sleep targets detected: {}", unmasked.join(", ")),
            evidence: Some(unmasked.join(", ")),
            fix_hint: Some(
                "sudo systemctl mask sleep.target suspend.target hibernate.target hybrid-sleep.target"
                    .into(),
            ),
        }
    }
}

fn check_linux_lid_switch() -> CheckItem {
    let Ok(content) = std::fs::read_to_string("/etc/systemd/logind.conf") else {
        return CheckItem {
            id: "linux.lid_switch".into(),
            category: "power".into(),
            title: "Laptop Lid-Close Policy".into(),
            severity: Severity::Skip,
            summary: "/etc/systemd/logind.conf not readable".into(),
            evidence: None,
            fix_hint: None,
        };
    };

    let has_ignore = content.lines().any(|line| {
        let l = line.trim();
        !l.starts_with('#') && l.starts_with("HandleLidSwitch=") && l.ends_with("ignore")
    });

    if has_ignore {
        CheckItem {
            id: "linux.lid_switch".into(),
            category: "power".into(),
            title: "Laptop Lid-Close Policy".into(),
            severity: Severity::Ok,
            summary: "HandleLidSwitch=ignore is configured".into(),
            evidence: None,
            fix_hint: None,
        }
    } else {
        CheckItem {
            id: "linux.lid_switch".into(),
            category: "power".into(),
            title: "Laptop Lid-Close Policy".into(),
            severity: Severity::Warn,
            summary: "HandleLidSwitch=ignore not found in /etc/systemd/logind.conf".into(),
            evidence: None,
            fix_hint: Some(
                "Set HandleLidSwitch=ignore & HandleLidSwitchExternalPower=ignore in /etc/systemd/logind.conf"
                    .into(),
            ),
        }
    }
}

fn find_wifi_iface_linux() -> Option<String> {
    let res = run_cmd("nmcli", &["-t", "-f", "DEVICE,TYPE", "dev", "status"])?;
    for line in res.stdout.lines() {
        let mut parts = line.split(':');
        if let (Some(dev), Some(kind)) = (parts.next(), parts.next()) {
            if kind == "wifi" {
                return Some(dev.to_string());
            }
        }
    }
    None
}

fn check_linux_wifi_powersave() -> CheckItem {
    let Some(iface) = find_wifi_iface_linux() else {
        return CheckItem {
            id: "linux.wifi_powersave".into(),
            category: "wifi".into(),
            title: "Wi-Fi Power Save Mode".into(),
            severity: Severity::Skip,
            summary: "No managed Wi-Fi interface detected".into(),
            evidence: None,
            fix_hint: None,
        };
    };

    let mut issues = Vec::new();
    let mut evidence = Vec::new();

    if let Some(res) = run_cmd("iw", &["dev", &iface, "get", "power_save"]) {
        evidence.push(format!("iw({}): {}", iface, res.stdout));
        if res.stdout.to_lowercase().contains(": on") {
            issues.push("Runtime iw power_save is ON".to_string());
        }
    }

    if let Some(nm_conf) =
        read_trimmed("/etc/NetworkManager/conf.d/default-wifi-powersave-on.conf")
    {
        if nm_conf.contains("wifi.powersave = 3") || nm_conf.contains("wifi.powersave=3") {
            issues.push("NetworkManager default-wifi-powersave-on.conf has wifi.powersave = 3".to_string());
        }
    }

    if issues.is_empty() {
        CheckItem {
            id: "linux.wifi_powersave".into(),
            category: "wifi".into(),
            title: "Wi-Fi Power Save Mode".into(),
            severity: Severity::Ok,
            summary: format!("Wi-Fi power save is disabled on {}", iface),
            evidence: if evidence.is_empty() {
                None
            } else {
                Some(evidence.join("; "))
            },
            fix_hint: None,
        }
    } else {
        CheckItem {
            id: "linux.wifi_powersave".into(),
            category: "wifi".into(),
            title: "Wi-Fi Power Save Mode".into(),
            severity: Severity::Fail,
            summary: issues.join("; "),
            evidence: Some(evidence.join("; ")),
            fix_hint: Some(format!(
                "Run `sudo iw dev {} set power_save off` and set `wifi.powersave = 2` in /etc/NetworkManager/conf.d/default-wifi-powersave-on.conf",
                iface
            )),
        }
    }
}

fn check_linux_iwlwifi_params() -> CheckItem {
    let ps_path = "/sys/module/iwlwifi/parameters/power_save";
    if !std::path::Path::new(ps_path).exists() {
        return CheckItem {
            id: "linux.iwlwifi_params".into(),
            category: "wifi".into(),
            title: "Intel iwlwifi Driver Stability".into(),
            severity: Severity::Skip,
            summary: "Intel iwlwifi module not loaded".into(),
            evidence: None,
            fix_hint: None,
        };
    }

    let power_save = read_trimmed(ps_path).unwrap_or_else(|| "?".into());
    let bt_coex =
        read_trimmed("/sys/module/iwlwifi/parameters/bt_coex_active").unwrap_or_else(|| "?".into());
    let scheme =
        read_trimmed("/sys/module/iwlmvm/parameters/power_scheme").unwrap_or_else(|| "?".into());

    let ev = format!(
        "power_save={}, bt_coex_active={}, iwlmvm.power_scheme={}",
        power_save, bt_coex, scheme
    );

    if power_save == "N" && scheme == "1" {
        CheckItem {
            id: "linux.iwlwifi_params".into(),
            category: "wifi".into(),
            title: "Intel iwlwifi Driver Stability".into(),
            severity: Severity::Ok,
            summary: "Intel iwlwifi driver is in active non-powersave mode".into(),
            evidence: Some(ev),
            fix_hint: None,
        }
    } else {
        CheckItem {
            id: "linux.iwlwifi_params".into(),
            category: "wifi".into(),
            title: "Intel iwlwifi Driver Stability".into(),
            severity: Severity::Warn,
            summary: "Intel iwlwifi power_scheme is not active (1); older Intel cards (e.g. 8265) may trigger SW reset disconnects".into(),
            evidence: Some(ev),
            fix_hint: Some(
                "Add `options iwlwifi power_save=0 bt_coex_active=0` and `options iwlmvm power_scheme=1` to /etc/modprobe.d/99-iwlwifi-stable.conf and reboot"
                    .into(),
            ),
        }
    }
}

fn check_linux_wifi_autoconnect() -> CheckItem {
    let Some(res) = run_cmd(
        "nmcli",
        &["-t", "-f", "ACTIVE,NAME,TYPE", "con", "show", "--active"],
    ) else {
        return CheckItem {
            id: "linux.wifi_autoconnect".into(),
            category: "wifi".into(),
            title: "Wi-Fi Infinite Autoconnect".into(),
            severity: Severity::Skip,
            summary: "nmcli unavailable".into(),
            evidence: None,
            fix_hint: None,
        };
    };

    let active_wifi = res.stdout.lines().find_map(|line| {
        let parts: Vec<&str> = line.split(':').collect();
        if parts.len() >= 3 && parts[0] == "yes" && parts[2].contains("wireless") {
            Some(parts[1].to_string())
        } else {
            None
        }
    });

    let Some(conn_name) = active_wifi else {
        return CheckItem {
            id: "linux.wifi_autoconnect".into(),
            category: "wifi".into(),
            title: "Wi-Fi Infinite Autoconnect".into(),
            severity: Severity::Skip,
            summary: "No active Wi-Fi connection".into(),
            evidence: None,
            fix_hint: None,
        };
    };

    let retries = run_cmd(
        "nmcli",
        &[
            "-g",
            "connection.autoconnect-retries",
            "con",
            "show",
            &conn_name,
        ],
    )
    .map(|r| r.stdout)
    .unwrap_or_default();

    if retries == "0" {
        CheckItem {
            id: "linux.wifi_autoconnect".into(),
            category: "wifi".into(),
            title: "Wi-Fi Infinite Autoconnect".into(),
            severity: Severity::Ok,
            summary: format!("'{}' has infinite autoconnect retries (0)", conn_name),
            evidence: None,
            fix_hint: None,
        }
    } else {
        CheckItem {
            id: "linux.wifi_autoconnect".into(),
            category: "wifi".into(),
            title: "Wi-Fi Infinite Autoconnect".into(),
            severity: Severity::Warn,
            summary: format!(
                "'{}' autoconnect-retries={} (may give up after router reboot)",
                conn_name, retries
            ),
            evidence: None,
            fix_hint: Some(format!(
                "sudo nmcli con modify \"{}\" connection.autoconnect yes connection.autoconnect-retries 0",
                conn_name
            )),
        }
    }
}

fn check_linux_battery_health() -> CheckItem {
    let base = "/sys/class/power_supply/BAT0";
    if !std::path::Path::new(base).exists() {
        return CheckItem {
            id: "linux.battery".into(),
            category: "power".into(),
            title: "Laptop Battery & AC Protection".into(),
            severity: Severity::Skip,
            summary: "No BAT0 battery found (desktop or VM)".into(),
            evidence: None,
            fix_hint: None,
        };
    }

    let cap = read_trimmed(&format!("{}/capacity", base)).unwrap_or_else(|| "?".into());
    let status = read_trimmed(&format!("{}/status", base)).unwrap_or_else(|| "?".into());
    let cycles = read_trimmed(&format!("{}/cycle_count", base)).unwrap_or_else(|| "?".into());
    let full: Option<f64> =
        read_trimmed(&format!("{}/energy_full", base)).and_then(|s| s.parse().ok());
    let design: Option<f64> =
        read_trimmed(&format!("{}/energy_full_design", base)).and_then(|s| s.parse().ok());

    let health_pct = match (full, design) {
        (Some(f), Some(d)) if d > 0.0 => Some((f / d) * 100.0),
        _ => None,
    };

    let ev = match health_pct {
        Some(h) => format!(
            "charge={}%, status={}, cycles={}, health={:.1}%",
            cap, status, cycles, h
        ),
        None => format!("charge={}%, status={}, cycles={}", cap, status, cycles),
    };

    if let Some(h) = health_pct {
        if h < 30.0 {
            return CheckItem {
                id: "linux.battery".into(),
                category: "power".into(),
                title: "Laptop Battery & AC Protection".into(),
                severity: Severity::Warn,
                summary: format!(
                    "Battery severely degraded ({:.1}% health, {}% charge) — ensure AC adapter stays firmly plugged in",
                    h, cap
                ),
                evidence: Some(ev),
                fix_hint: Some("Keep 65W+ AC plugged in; consider TLP charge thresholds (50-60%) or UPS.".into()),
            };
        }
    }

    CheckItem {
        id: "linux.battery".into(),
        category: "power".into(),
        title: "Laptop Battery & AC Protection".into(),
        severity: Severity::Ok,
        summary: format!("Battery {}% ({})", cap, status),
        evidence: Some(ev),
        fix_hint: None,
    }
}

fn check_linux_wireguard_docker_forward() -> CheckItem {
    let has_wg = run_cmd("ip", &["link", "show", "type", "wireguard"])
        .map(|r| !r.stdout.is_empty())
        .unwrap_or(false);
    if !has_wg {
        return CheckItem {
            id: "linux.wg_forward".into(),
            category: "network".into(),
            title: "WireGuard & IP Forwarding".into(),
            severity: Severity::Skip,
            summary: "No active WireGuard interface found".into(),
            evidence: None,
            fix_hint: None,
        };
    }

    let ip_fwd = read_trimmed("/proc/sys/net/ipv4/ip_forward").unwrap_or_else(|| "0".into());
    if ip_fwd == "1" {
        CheckItem {
            id: "linux.wg_forward".into(),
            category: "network".into(),
            title: "WireGuard & IP Forwarding".into(),
            severity: Severity::Ok,
            summary: "WireGuard active and net.ipv4.ip_forward=1".into(),
            evidence: None,
            fix_hint: None,
        }
    } else {
        CheckItem {
            id: "linux.wg_forward".into(),
            category: "network".into(),
            title: "WireGuard & IP Forwarding".into(),
            severity: Severity::Ok,
            summary: "WireGuard client interface active (ip_forward=0; enable only if acting as relay/hub)".into(),
            evidence: None,
            fix_hint: None,
        }
    }
}

fn check_linux_journald_limit() -> CheckItem {
    let has_limit = std::fs::read_dir("/etc/systemd/journald.conf.d")
        .ok()
        .map(|entries| {
            entries.flatten().any(|e| {
                std::fs::read_to_string(e.path())
                    .map(|c| c.contains("SystemMaxUse="))
                    .unwrap_or(false)
            })
        })
        .unwrap_or(false);

    if has_limit {
        CheckItem {
            id: "linux.journald_cap".into(),
            category: "logging".into(),
            title: "Systemd Journal Disk Cap".into(),
            severity: Severity::Ok,
            summary: "SystemMaxUse cap is configured in /etc/systemd/journald.conf.d/".into(),
            evidence: None,
            fix_hint: None,
        }
    } else {
        CheckItem {
            id: "linux.journald_cap".into(),
            category: "logging".into(),
            title: "Systemd Journal Disk Cap".into(),
            severity: Severity::Warn,
            summary: "No SystemMaxUse cap found for systemd-journald".into(),
            evidence: None,
            fix_hint: Some(
                "Create /etc/systemd/journald.conf.d/99-size-limit.conf with `SystemMaxUse=100M`"
                    .into(),
            ),
        }
    }
}

fn check_linux_kernel_wifi_errors() -> CheckItem {
    let Some(res) = run_cmd("journalctl", &["-k", "--since", "24 hours ago", "--no-pager"]) else {
        return CheckItem {
            id: "linux.kernel_wifi_err".into(),
            category: "wifi".into(),
            title: "Recent Kernel Wi-Fi Errors (24h)".into(),
            severity: Severity::Skip,
            summary: "Cannot read kernel journal (may require adm/systemd-journal group)".into(),
            evidence: None,
            fix_hint: None,
        };
    };

    let hits: Vec<&str> = res
        .stdout
        .lines()
        .filter(|l| {
            l.contains("Device error - SW reset")
                || l.contains("HW problem")
                || l.contains("0x0BADCAFE")
                || l.contains("Microcode SW error")
        })
        .collect();

    if hits.is_empty() {
        CheckItem {
            id: "linux.kernel_wifi_err".into(),
            category: "wifi".into(),
            title: "Recent Kernel Wi-Fi Errors (24h)".into(),
            severity: Severity::Ok,
            summary: "No Wi-Fi firmware crashes detected in the last 24h".into(),
            evidence: None,
            fix_hint: None,
        }
    } else {
        let last = hits.last().copied().unwrap_or_default();
        CheckItem {
            id: "linux.kernel_wifi_err".into(),
            category: "wifi".into(),
            title: "Recent Kernel Wi-Fi Errors (24h)".into(),
            severity: Severity::Warn,
            summary: format!("Detected {} Wi-Fi firmware error(s) in last 24h", hits.len()),
            evidence: Some(last.to_string()),
            fix_hint: Some("Disable Wi-Fi power_save and apply iwlwifi power_scheme=1.".into()),
        }
    }
}

// ==================== macOS Checks ====================

fn check_macos_power_sleep() -> CheckItem {
    let Some(res) = run_cmd("pmset", &["-g"]) else {
        return CheckItem {
            id: "macos.sleep".into(),
            category: "power".into(),
            title: "macOS Sleep Policy".into(),
            severity: Severity::Skip,
            summary: "pmset unavailable".into(),
            evidence: None,
            fix_hint: None,
        };
    };

    let sleep_line = res
        .stdout
        .lines()
        .find(|l| l.trim_start().starts_with("sleep"))
        .map(|l| l.trim().to_string())
        .unwrap_or_else(|| "unknown".into());

    CheckItem {
        id: "macos.sleep".into(),
        category: "power".into(),
        title: "macOS Sleep Policy".into(),
        severity: Severity::Ok,
        summary: format!("Current pmset sleep setting: {}", sleep_line),
        evidence: None,
        fix_hint: None,
    }
}

fn check_macos_battery() -> CheckItem {
    let Some(res) = run_cmd("pmset", &["-g", "batt"]) else {
        return CheckItem {
            id: "macos.battery".into(),
            category: "power".into(),
            title: "macOS Power Source".into(),
            severity: Severity::Skip,
            summary: "pmset -g batt unavailable".into(),
            evidence: None,
            fix_hint: None,
        };
    };

    let summary_line = res
        .stdout
        .lines()
        .nth(1)
        .unwrap_or("Power status available")
        .trim()
        .to_string();

    CheckItem {
        id: "macos.battery".into(),
        category: "power".into(),
        title: "macOS Power Source".into(),
        severity: Severity::Ok,
        summary: summary_line,
        evidence: None,
        fix_hint: None,
    }
}

fn check_macos_wireguard() -> CheckItem {
    let report = crate::discover::run_discover();
    if !report.vpn_tunnels.is_empty() {
        CheckItem {
            id: "macos.vpn".into(),
            category: "network".into(),
            title: "Active VPN / Tunnel Interfaces".into(),
            severity: Severity::Ok,
            summary: format!("Detected {} active tunnel interface(s)", report.vpn_tunnels.len()),
            evidence: Some(report.vpn_tunnels.join("; ")),
            fix_hint: None,
        }
    } else {
        CheckItem {
            id: "macos.vpn".into(),
            category: "network".into(),
            title: "Active VPN / Tunnel Interfaces".into(),
            severity: Severity::Skip,
            summary: "No active VPN/tunnel interface detected".into(),
            evidence: None,
            fix_hint: None,
        }
    }
}

// ==================== Windows Checks ====================

fn check_windows_power_plan() -> CheckItem {
    let Some(res) = run_cmd("powercfg", &["/getactivescheme"]) else {
        return CheckItem {
            id: "windows.power_plan".into(),
            category: "power".into(),
            title: "Windows Active Power Plan".into(),
            severity: Severity::Skip,
            summary: "powercfg unavailable".into(),
            evidence: None,
            fix_hint: None,
        };
    };

    let lower = res.stdout.to_ascii_lowercase();
    if lower.contains("power saver") || lower.contains("节能") {
        CheckItem {
            id: "windows.power_plan".into(),
            category: "power".into(),
            title: "Windows Active Power Plan".into(),
            severity: Severity::Warn,
            summary: "Power Saver plan is active (may throttle NIC or trigger sleep)".into(),
            evidence: Some(res.stdout),
            fix_hint: Some("Switch to Balanced or High Performance plan via `powercfg /setactive SCHEME_MIN`.".into()),
        }
    } else {
        CheckItem {
            id: "windows.power_plan".into(),
            category: "power".into(),
            title: "Windows Active Power Plan".into(),
            severity: Severity::Ok,
            summary: format!("Active scheme: {}", res.stdout),
            evidence: None,
            fix_hint: None,
        }
    }
}

fn check_windows_vpn_tunnels() -> CheckItem {
    let report = crate::discover::run_discover();
    if !report.vpn_tunnels.is_empty() {
        CheckItem {
            id: "windows.vpn".into(),
            category: "network".into(),
            title: "Active VPN / Tunnel Interfaces".into(),
            severity: Severity::Ok,
            summary: format!("Detected {} active tunnel interface(s)", report.vpn_tunnels.len()),
            evidence: Some(report.vpn_tunnels.join("; ")),
            fix_hint: None,
        }
    } else {
        CheckItem {
            id: "windows.vpn".into(),
            category: "network".into(),
            title: "Active VPN / Tunnel Interfaces".into(),
            severity: Severity::Skip,
            summary: "No active VPN/tunnel interface detected".into(),
            evidence: None,
            fix_hint: None,
        }
    }
}
