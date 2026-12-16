<p align="center">
  <img src="./assets/banner.jpg" alt="doctor-rs — AI-Native Cross-Platform Network & System Diagnostic CLI" width="100%" />
</p>

# doctor-rs

<p align="center">
  <a href="./README.md">简体中文</a> | <strong>English</strong>
</p>

> **Zero-assumption, AI-native cross-platform (Linux / macOS / Windows) network & system pitfall diagnostic CLI with automatic topology discovery and bounded black-box attribution logging.**

[![License: MIT](https://img.shields.io/badge/License-MIT-blue.svg)](LICENSE)
[![Rust](https://img.shields.io/badge/Made%20with-Rust-orange.svg)](https://www.rust-lang.org/)
[![Platforms](https://img.shields.io/badge/Platform-Linux%20%7C%20macOS%20%7C%20Windows-brightgreen.svg)](https://github.com/jqlong17/doctor-rs/releases)

---

## Core Philosophy

1. **Zero Hardcoded Assumptions**: `doctor-rs` never assumes your cloud vendor, subnet, or device list. Start with `doctor-rs discover` to automatically sniff your interfaces, active VPN peers (WireGuard / Tailscale), default gateway, local proxies, LAN neighbors, and `~/.ssh/config` peers.
2. **Real-World Server Pitfall Rules**: Turns hard-won Linux/macOS server pitfalls (Wi-Fi power-save disconnects, Intel `iwlwifi` firmware resets, lid-close sleep, degraded laptop batteries, journald bloat) into repeatable checks with safe `--fix` auto-remediation.
3. **Attribution-First Black-Box Logging**: Built-in rolling JSONL log (`--max-log-mb 100`) that captures recent kernel / NetworkManager error clues at the exact moment an outage happens.
4. **AI-Native by Default**: Every command supports `--json` so a host AI agent (Antigravity, Claude Code, Codex) can discover your environment, audit pitfalls, diagnose multi-host connectivity, and remediate issues autonomously.

---

## Features

| Subcommand | Description |
| --- | --- |
| `doctor-rs discover [--json]` | Auto-discovers host network topology: active interfaces, VPN tunnels & active peers (WireGuard / Tailscale, skipping inactive standby peers), default gateway, local proxies, LAN neighbors, and `~/.ssh/config` peers (hostnames & ports only, never reads keys). |
| `doctor-rs doctor [--fix] [--dry-run] [--json]` | Scans Linux/macOS/Windows system & network pitfalls and optionally applies safe idempotent remediations (`--fix`, previewable via `--dry-run`). |
| `doctor-rs mesh [--auto] [--json]` | Multi-device connectivity check (ICMP latency + TCP port reachability). With no arguments (or `--auto`), automatically probes discovered gateway, active VPN peers, and SSH peers. |
| `doctor-rs watch [--auto] [OPTIONS]` | Lightweight black-box watcher with strict `--max-log-mb` (default `100`) rolling cap and automatic outage attribution clues. Pass `--auto` for zero-config watching. |
| `doctor-rs init-config [--auto]` | Generates `mesh.toml` (pass `--auto` to populate directly from `discover`). |

---

## Quick Start

### Download Prebuilt Binary
Download the latest single binary (~1 MB, zero dependencies) for **Linux x86_64**, **macOS ARM64**, or **Windows x86_64 (`.exe`)** from [Releases](https://github.com/jqlong17/doctor-rs/releases).

### Build from Source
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

### 2. Scan & Auto-Fix System Pitfalls (`doctor`)
```bash
doctor-rs doctor
doctor-rs doctor --fix --dry-run   # preview safe fixes
doctor-rs doctor --fix             # apply safe fixes & re-scan
doctor-rs doctor --json
```

### 3. Probe Multi-Device Connectivity (`mesh`)
```bash
# Zero-config: auto-discovers gateway, active WireGuard/Tailscale peers & ~/.ssh/config peers
doctor-rs mesh

# Or generate an editable config from local discovery
doctor-rs init-config --auto --path ~/.config/doctor-rs/mesh.toml
doctor-rs mesh --config ~/.config/doctor-rs/mesh.toml
```

### 4. Start Zero-Config Black-Box Watcher (`watch`)
```bash
# Auto-discovers gateway, active VPN peers, and local proxy; strictly capped at 100MB
doctor-rs watch \
  --auto \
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
