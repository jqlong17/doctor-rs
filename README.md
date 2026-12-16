# doctor-rs

> **Zero-assumption, AI-native Linux & macOS network / system pitfall diagnostic CLI with automatic topology discovery and bounded black-box attribution logging.**  
> 专为开发者与宿主 AI（Antigravity / Claude Code / Codex）打造的零预设 Rust 单文件网络与系统暗坑诊断 CLI。

[![License: MIT](https://img.shields.io/badge/License-MIT-blue.svg)](LICENSE)
[![Rust](https://img.shields.io/badge/Made%20with-Rust-orange.svg)](https://www.rust-lang.org/)

---

## Core Philosophy

1. **Zero Hardcoded Assumptions**: `doctor-rs` never assumes your cloud vendor, subnet, or device list. Start with `doctor-rs discover` to automatically sniff your interfaces, VPN tunnels, default gateway, local proxies, LAN neighbors, and `~/.ssh/config` peers.
2. **Real-World Server Pitfall Rules**: Turns hard-won Linux/macOS server pitfalls (Wi-Fi power-save disconnects, Intel `iwlwifi` firmware resets, lid-close sleep, degraded laptop batteries, journald bloat) into repeatable checks with actionable fix hints.
3. **Attribution-First Black-Box Logging**: Built-in rolling JSONL log (`--max-log-mb 100`) that captures recent kernel / NetworkManager error clues at the exact moment an outage happens.
4. **AI-Native by Default**: Every command supports `--json` so a host AI agent can discover your environment, audit pitfalls, diagnose multi-host connectivity, and remediate issues autonomously.

---

## Features

| Subcommand | Description |
| --- | --- |
| `doctor-rs discover [--json]` | Auto-discovers host network topology: active interfaces, VPN/tunnel interfaces (`wg*`/`utun*`/`tailscale*`), default gateway, local proxy ports/env, LAN neighbors, and `~/.ssh/config` peers (hostnames & ports only, never reads keys). |
| `doctor-rs doctor [--json]` | Scans Linux/macOS system & network pitfalls: systemd sleep targets, lid-close policy, Wi-Fi `power_save`, Intel `iwlwifi` stability params, infinite autoconnect, battery health, WireGuard forwarding, `journald` disk cap, and 24h kernel Wi-Fi crashes. |
| `doctor-rs mesh [--auto] [--json]` | Multi-device connectivity check (ICMP latency + TCP port reachability). With no arguments (or `--auto`), automatically probes discovered gateway and SSH peers. |
| `doctor-rs watch [OPTIONS]` | Lightweight black-box watcher with strict `--max-log-mb` (default `100`) rolling cap and automatic kernel/NetworkManager outage attribution clues. |
| `doctor-rs init-config [--auto]` | Generates `mesh.toml` (pass `--auto` to populate directly from `discover`). |

---

## Quick Start

### Build from Source (~800 KB single binary)
```bash
git clone https://github.com/jqlong17/doctor-rs.git
cd doctor-rs
cargo build --release
./target/release/doctor-rs --help
```

### 1. Auto-Discover Host Environment (`discover`)
```bash
doctor-rs discover
doctor-rs discover --json
```

### 2. Scan System & Network Pitfalls (`doctor`)
```bash
doctor-rs doctor
doctor-rs doctor --json
```

### 3. Probe Multi-Device Connectivity (`mesh`)
```bash
# Zero-config: auto-discovers gateway & ~/.ssh/config peers
doctor-rs mesh

# Or generate an editable config from local discovery
doctor-rs init-config --auto --path ~/.config/doctor-rs/mesh.toml
doctor-rs mesh --config ~/.config/doctor-rs/mesh.toml
```

### 4. Start Black-Box Watcher (`watch`)
```bash
# Continuous 24/7 watcher (checks every 60s, strictly capped at 100MB)
doctor-rs watch \
  --interval 60 \
  --max-log-mb 100 \
  --log-file ~/logs/doctor-watch.jsonl
```

---

## Recommended AI Agent Workflow

```bash
# Step 1: Let the host AI discover the machine's real network world
doctor-rs discover --json

# Step 2: Audit OS & driver pitfalls
doctor-rs doctor --json

# Step 3: Verify reachability to discovered peers
doctor-rs mesh --auto --json
```

## License

MIT © 2026 [jqlong17](https://github.com/jqlong17)
