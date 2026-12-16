use crate::model::{DiscoverReport, DoctorReport, MeshReport, Severity, WatchEvent};

const RESET: &str = "\x1b[0m";
const BOLD: &str = "\x1b[1m";
const DIM: &str = "\x1b[2m";
const GREEN: &str = "\x1b[32m";
const YELLOW: &str = "\x1b[33m";
const RED: &str = "\x1b[31m";
const CYAN: &str = "\x1b[36m";

fn badge(sev: Severity) -> String {
    match sev {
        Severity::Ok => format!("{GREEN}[ OK ]{RESET}"),
        Severity::Warn => format!("{YELLOW}[WARN]{RESET}"),
        Severity::Fail => format!("{RED}[FAIL]{RESET}"),
        Severity::Skip => format!("{DIM}[SKIP]{RESET}"),
    }
}

pub fn print_doctor_report(report: &DoctorReport, as_json: bool) {
    if as_json {
        println!(
            "{}",
            serde_json::to_string_pretty(report).unwrap_or_else(|_| "{}".to_string())
        );
        return;
    }

    println!(
        "{BOLD}{CYAN}doctor-rs v{}{RESET}  host={BOLD}{}{RESET}  os={}/{}  time={}",
        report.version, report.hostname, report.os, report.arch, report.timestamp
    );
    println!("{}", "─".repeat(72));

    for item in &report.checks {
        println!(
            "{} {BOLD}{}{RESET} ({DIM}{}{RESET}) — {}",
            badge(item.severity),
            item.title,
            item.id,
            item.summary
        );
        if let Some(ev) = &item.evidence {
            println!("       {DIM}evidence:{RESET} {}", ev);
        }
        if let Some(fix) = &item.fix_hint {
            println!("       {CYAN}fix hint:{RESET} {}", fix);
        }
    }

    println!("{}", "─".repeat(72));
    println!(
        "Summary: {GREEN}{} OK{RESET} | {YELLOW}{} WARN{RESET} | {RED}{} FAIL{RESET} | {DIM}{} SKIP{RESET} (total {})",
        report.summary.ok,
        report.summary.warn,
        report.summary.fail,
        report.summary.skip,
        report.summary.total
    );

    if !report.fix_results.is_empty() {
        println!("\n{BOLD}{CYAN}Auto-Fix Results:{RESET}");
        for f in &report.fix_results {
            let tag = if f.applied {
                format!("{GREEN}[FIXED]{RESET}")
            } else {
                format!("{YELLOW}[INFO ]{RESET}")
            };
            println!("  {} {} — {}", tag, f.check_id, f.message);
        }
    }
}

pub fn print_watch_event(ev: &WatchEvent, as_json: bool) {
    if as_json {
        println!(
            "{}",
            serde_json::to_string(ev).unwrap_or_else(|_| "{}".to_string())
        );
        return;
    }

    let mut parts = Vec::new();
    if let Some(wifi) = &ev.wifi {
        parts.push(format!("wifi={}", wifi));
    }
    for p in &ev.probes {
        let state = if p.ok {
            match p.latency_ms {
                Some(ms) => format!("{:.2}ms", ms),
                None => "OK".to_string(),
            }
        } else {
            "FAIL".to_string()
        };
        parts.push(format!("{}={}", p.name, state));
    }

    println!("{} {} {}", ev.timestamp, badge(ev.status), parts.join("  "));
    for clue in &ev.attribution_clues {
        println!("       {YELLOW}clue:{RESET} {}", clue);
    }
}

pub fn print_mesh_report(report: &MeshReport, as_json: bool) {
    if as_json {
        println!(
            "{}",
            serde_json::to_string_pretty(report).unwrap_or_else(|_| "{}".to_string())
        );
        return;
    }

    println!(
        "{BOLD}{CYAN}doctor-rs mesh{RESET}  from={BOLD}{}{RESET}  time={}",
        report.hostname, report.timestamp
    );
    println!("{}", "─".repeat(72));

    for r in &report.results {
        let ping_str = if r.ping_ok {
            match r.ping_ms {
                Some(ms) => format!("ping={:.2}ms", ms),
                None => "ping=OK".to_string(),
            }
        } else {
            "ping=FAIL".to_string()
        };

        let tcp_str = match (r.tcp_port, r.tcp_ok, r.tcp_ms) {
            (Some(port), Some(true), Some(ms)) => format!("  tcp:{}={:.2}ms", port, ms),
            (Some(port), Some(true), None) => format!("  tcp:{}=OK", port),
            (Some(port), Some(false), _) => format!("  tcp:{}=FAIL", port),
            _ => String::new(),
        };

        let role_str = r
            .role
            .as_deref()
            .map(|role| format!(" [{}]", role))
            .unwrap_or_default();

        println!(
            "{} {BOLD}{}{RESET}{} ({})  {}{}",
            badge(r.status),
            r.name,
            role_str,
            r.host,
            ping_str,
            tcp_str
        );
    }

    println!("{}", "─".repeat(72));
    println!(
        "Reachable: {}/{} peers",
        report.reachable, report.total
    );
}

pub fn print_discover_report(report: &DiscoverReport, as_json: bool) {
    if as_json {
        println!(
            "{}",
            serde_json::to_string_pretty(report).unwrap_or_else(|_| "{}".to_string())
        );
        return;
    }

    println!(
        "{BOLD}{CYAN}doctor-rs discover{RESET}  host={BOLD}{}{RESET}  os={}/{}  time={}",
        report.hostname, report.os, report.arch, report.timestamp
    );
    println!("{}", "─".repeat(72));

    println!(
        "{BOLD}Default Gateway:{RESET} {}",
        report.default_gateway.as_deref().unwrap_or("none")
    );

    println!("{BOLD}Interfaces ({}):{RESET}", report.interfaces.len());
    for iface in &report.interfaces {
        let tag = if iface.is_tunnel {
            format!(" {CYAN}[tunnel]{RESET}")
        } else {
            String::new()
        };
        println!("  - {}{} : {}", iface.name, tag, iface.ips.join(", "));
    }

    println!("{BOLD}VPN Peers ({}):{RESET}", report.vpn_peers.len());
    if report.vpn_peers.is_empty() {
        println!("  {DIM}(none detected){RESET}");
    } else {
        for vp in &report.vpn_peers {
            println!("  - {} [{}] via {} -> {}", vp.name, vp.kind, vp.interface, vp.ip);
        }
    }

    println!("{BOLD}Local Proxies ({}):{RESET}", report.local_proxies.len());
    if report.local_proxies.is_empty() {
        println!("  {DIM}(none detected){RESET}");
    } else {
        for p in &report.local_proxies {
            println!("  - {} ({})", p.endpoint, p.source);
        }
    }

    println!("{BOLD}SSH Config Peers ({}):{RESET}", report.ssh_hosts.len());
    if report.ssh_hosts.is_empty() {
        println!("  {DIM}(none found in ~/.ssh/config){RESET}");
    } else {
        for h in &report.ssh_hosts {
            let target = h.hostname.as_deref().unwrap_or(&h.alias);
            let port = h.port.map(|p| format!(":{}", p)).unwrap_or_default();
            println!("  - {} -> {}{}", h.alias, target, port);
        }
    }

    println!("{BOLD}LAN Neighbors ({}):{RESET}", report.lan_neighbors.len());
    if report.lan_neighbors.is_empty() {
        println!("  {DIM}(none in ARP/neighbor table){RESET}");
    } else {
        println!("  {}", report.lan_neighbors.join(", "));
    }

    println!("{}", "─".repeat(72));
    println!(
        "{DIM}Tip: Run `doctor-rs mesh --auto` to probe discovered peers, or `doctor-rs discover --json` for AI agents.{RESET}"
    );
}
