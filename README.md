<p align="center">
  <img src="./assets/banner.jpg" alt="doctor-rs — AI-Native Cross-Platform Network & System Diagnostic CLI" width="100%" />
</p>

# doctor-rs

<p align="center">
  <strong>简体中文</strong> | <a href="./README.en.md">English</a>
</p>

> **零预设、AI-Native 的全平台（Linux / macOS / Windows）多端网络与系统暗坑诊断 CLI，内置限容黑匣子守夜与断网自动归因。**  
> 专为家庭服务器（HomeLab / 旧笔记本改造 Linux 宿主机）、多端互通环境以及宿主 AI（Antigravity / Claude Code / Codex）打造的单文件 Rust 运维诊断工具。

[![License: MIT](https://img.shields.io/badge/License-MIT-blue.svg)](LICENSE)
[![Rust](https://img.shields.io/badge/Made%20with-Rust-orange.svg)](https://www.rust-lang.org/)
[![Platforms](https://img.shields.io/badge/Platform-Linux%20%7C%20macOS%20%7C%20Windows-brightgreen.svg)](https://github.com/jqlong17/doctor-rs/releases)

---

## 为什么做 `doctor-rs`？

把闲置旧笔记本（如 ThinkPad）改造成 7×24 Linux 家庭服务器或 AI Agent 宿主机时，桌面操作系统默认藏着大量隐蔽暗坑：
- **合盖休眠与自动挂起**：盖上盖子后半夜悄悄断网失联；
- **Wi-Fi 省电与驱动固件崩溃**：Ubuntu 默认开启 `wifi.powersave`，老款网卡（如 Intel 8265 `iwlwifi`）会频繁触发 `Device error - SW reset` 掉线；
- **老化电池断电风险**：电池容量严重衰减，一旦电源线松动几分钟内直接关机；
- **多机网络与代理冲突**：WireGuard 跨节点转发被拦截、备用隧道误报、本地代理端口失活；
- **断网后无从归因**：醒来只知道机器离线了，不知道**几点断的、为什么断的**。

`doctor-rs` 编译后仅 **~1 MB 单文件二进制、零运行依赖**，坚持四大核心理念：
1. **零硬编码假设**：不预设你的云厂商、私网网段或设备清单，先用 `discover` 自动嗅探宿主机真实网络拓扑；
2. **实战暗坑规则库**：把 Linux / macOS 服务器暗坑沉淀为可重复执行的体检与 `--fix` 安全自愈；
3. **内置限容黑匣子**：`watch` 自带 `--max-log-mb 100` 环形日志裁剪（超过上限自动丢弃最旧记录），并在断网瞬间自动抓取最近 3 分钟内核 / NetworkManager 报错线索用于归因；
4. **AI-Native 原生友好**：所有子命令均支持 `--json` 结构化输出，宿主 AI 一条命令即可完成“嗅探 → 体检 → 诊断 → 修复”。

---

## 核心功能

| 子命令 | 说明 |
| --- | --- |
| `doctor-rs discover [--json]` | 自动嗅探宿主机网络拓扑：活跃网卡、VPN 隧道与活跃对端（WireGuard / Tailscale，自动过滤未握手的备用节点）、默认网关、本地代理、局域网邻居以及 `~/.ssh/config` 主机列表（仅读主机名和端口，绝不碰密钥）。 |
| `doctor-rs doctor [--fix] [--dry-run] [--json]` | 扫描 Linux / macOS / Windows 系统与网络暗坑（Linux 休眠策略、合盖设置、Wi-Fi 省电、Intel `iwlwifi` 稳定参数、无限重连、电池健康、`journald` 磁盘上限、24h 内核 Wi-Fi 崩溃；macOS `pmset`；Windows `powercfg` 电源计划与 VPN 隧道），支持 `--fix` 一键安全修复。 |
| `doctor-rs mesh [--auto] [--json]` | 多设备连通性诊断（ICMP 延迟 + TCP 端口探活）。不带参数时自动探测嗅探到的网关、活跃 VPN 对端与 SSH 主机。 |
| `doctor-rs watch [--auto] [OPTIONS]` | 轻量黑匣子守夜，严格控制日志体积上限（默认 `100 MB`），断网自动抓取归因线索；加 `--auto` 实现零配置启动。 |
| `doctor-rs init-config [--auto]` | 生成 `mesh.toml` 配置文件（加 `--auto` 直接按本地嗅探结果自动填充）。 |

---

## 快速开始

### 从 Release 直接下载（推荐）
前往 [Releases](https://github.com/jqlong17/doctor-rs/releases) 下载对应平台单文件二进制（**Linux x86_64** / **macOS ARM64** / **Windows x86_64 `.exe`**），解压即可运行，无需安装任何运行环境。

### 从源码编译
```bash
git clone https://github.com/jqlong17/doctor-rs.git
cd doctor-rs
cargo build --release
./target/release/doctor-rs --help
```

### 1. 自动嗅探宿主机环境（`discover`）
```bash
doctor-rs discover
doctor-rs discover --json
```

### 2. 系统与网络暗坑体检及自愈（`doctor`）
```bash
doctor-rs doctor
doctor-rs doctor --fix --dry-run   # 预览安全修复命令
doctor-rs doctor --fix             # 执行安全修复并自动复检
doctor-rs doctor --json
```

### 3. 多设备连通性诊断（`mesh`）
```bash
# 零配置：自动探测网关、活跃 WireGuard/Tailscale 对端及 ~/.ssh/config 主机
doctor-rs mesh

# 或基于嗅探结果生成可编辑配置文件
doctor-rs init-config --auto --path ~/.config/doctor-rs/mesh.toml
doctor-rs mesh --config ~/.config/doctor-rs/mesh.toml
```

### 4. 开启零配置黑匣子守夜（`watch`）
```bash
# 每 60 秒记录一次，日志严格限制在 100 MB 以内，断网自动记录内核归因线索
doctor-rs watch \
  --auto \
  --interval 60 \
  --max-log-mb 100 \
  --log-file ~/logs/doctor-watch.jsonl
```

---

## 推荐的宿主 AI 协同工作流

当你把 `doctor-rs` 安装在服务器上后，宿主 AI（如 Antigravity / Claude Code / Codex）只需执行三步即可全面接管诊断：

```bash
# 1. 让 AI 自动嗅探当前机器所处的真实网络世界
doctor-rs discover --json

# 2. 让 AI 扫描系统与网卡暗坑（需要时附带 --fix 自动修复）
doctor-rs doctor --json

# 3. 让 AI 核验多机连通性与昨夜黑匣子日志
doctor-rs mesh --auto --json
```

## 开源协议

MIT © 2026 [jqlong17](https://github.com/jqlong17)
