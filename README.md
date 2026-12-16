# doctor-rs

> **AI-native Linux & macOS home-server network / system pitfall diagnostic CLI with black-box attribution logging.**  
> 专为家庭服务器（HomeLab / 旧笔记本改造 Linux 宿主机 / AI Agent 宿主机）打造的 Rust 单文件诊断与守夜工具。

[![License: MIT](https://img.shields.io/badge/License-MIT-blue.svg)](LICENSE)
[![Rust](https://img.shields.io/badge/Made%20with-Rust-orange.svg)](https://www.rust-lang.org/)

---

## Why `doctor-rs`?

Turning an old laptop (e.g., ThinkPad X1 Carbon) into a 24/7 Linux home server or AI agent host comes with hidden desktop-OS pitfalls:
- **Lid-close & idle suspend** silently putting your server to sleep overnight;
- **Wi-Fi power-save & driver bugs** (e.g., Intel `iwlwifi` `Device error - SW reset`) dropping connections hours later;
- **Degraded laptop batteries** risking instant shutdown if AC power loosens;
- **Multi-node WireGuard / Docker / Proxy conflicts** breaking cross-host reachability;
- **No outage black-box**: waking up to an offline machine without knowing *when* or *why* it dropped.

`doctor-rs` compiles to a **single zero-dependency binary (~2 MB)** with **built-in 100 MB bounded JSONL logging** and native **`--json` output**, making it effortless for both humans and AI agents (Antigravity, Claude Code, Codex) to diagnose and fix issues automatically.

---

## Features

| Subcommand | Description |
| --- | --- |
| `doctor-rs doctor [--json]` | Scans Linux/macOS system & network pitfalls: systemd sleep targets, lid-close policy, Wi-Fi `power_save`, Intel `iwlwifi` stability params, infinite autoconnect, battery health, WireGuard forwarding, `journald` disk cap, and 24h kernel Wi-Fi crashes. |
| `doctor-rs watch [OPTIONS]` | Lightweight black-box watcher. Probes gateway, WireGuard/LAN peers, and local proxy. Automatically captures recent `dmesg`/`NetworkManager` error clues on outages for root-cause attribution, and enforces a strict `--max-log-mb` (default `100`) rolling cap. |
| `doctor-rs mesh [OPTIONS]` | Multi-device connectivity check (ICMP latency + TCP port reachability) across your laptop, cloud hub, and home server. |
| `doctor-rs init-config` | Generates a starter `mesh.toml` configuration file. |

---

## Quick Start

### Build from Source
```bash
git clone https://github.com/jqlong17/doctor-rs.git
cd doctor-rs
cargo build --release
./target/release/doctor-rs --help
```

### 1. Run System & Network Pitfall Scan (`doctor`)
```bash
# Human-readable colored report
doctor-rs doctor

# Structured JSON report for AI agents
doctor-rs doctor --json
```

### 2. Run Multi-Device Connectivity Check (`mesh`)
```bash
# Ad-hoc peers
doctor-rs mesh \
  --peer router=192.168.1.1 \
  --peer cloud-hub=10.66.0.1:22 \
  --peer home-server=10.66.0.2:22

# Or generate and use mesh.toml
doctor-rs init-config --path ~/.config/doctor-rs/mesh.toml
doctor-rs mesh --config ~/.config/doctor-rs/mesh.toml
```

### 3. Start Black-Box Watcher (`watch`)
```bash
# Single probe test
doctor-rs watch \
  --once \
  --peer wg=10.66.0.1 \
  --proxy 127.0.0.1:7897 \
  --log-file ~/logs/doctor-watch.jsonl

# Continuous 24/7 watcher (checks every 60s, strictly capped at 100MB)
doctor-rs watch \
  --interval 60 \
  --max-log-mb 100 \
  --peer wg=10.66.0.1 \
  --proxy 127.0.0.1:7897 \
  --log-file ~/logs/doctor-watch.jsonl
```

---

## AI-Native Design

Every subcommand supports `--json`:
- `doctor-rs doctor --json` returns structured `checks[]` with `id`, `severity` (`OK`/`WARN`/`FAIL`/`SKIP`), `evidence`, and `fix_hint`.
- `doctor-rs watch` writes one JSON object per line (`.jsonl`), including `attribution_clues` captured from kernel/NetworkManager logs at the exact moment a drop occurs.

AI coding/ops agents can invoke `doctor-rs` directly to audit a host, inspect overnight outage logs, and apply targeted fixes without scraping messy terminal tables.

---

## Roadmap
- [x] `doctor`: Linux/macOS power, Wi-Fi powersave, Intel `iwlwifi`, battery, `journald`, and kernel Wi-Fi error diagnostics
- [x] `watch`: Built-in bounded JSONL black-box logger + outage attribution clues
- [x] `mesh`: Multi-node ICMP + TCP reachability matrix
- [ ] `doctor --fix`: Optional interactive / safe auto-remediation mode
- [ ] IPv6 public reachability & DDNS drift checks
- [ ] Pluggable webhook / email alerts on persistent outage

## License

MIT © 2026 [jqlong17](https://github.com/jqlong17)
