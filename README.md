<div align="center">

<img src="assets/logo.jpg" alt="Trojan-Go Hardened Logo" width="128" />

# Trojan-Go Hardened

**现代 Go 工具链重构与服务端安全加固维护版 · 零协议魔改 · 零依赖一键部署**  
*A hardened, actively maintained Trojan-Go server built with Go 1.27.5 — zero wire-protocol modifications, zero-dependency deployment.*

[![Release](https://img.shields.io/github/v/release/luka515/Trojan-go?style=flat-square&color=10b981)](https://github.com/luka515/Trojan-go/releases)
[![Go Version](https://img.shields.io/badge/Go-1.27.5-00ADD8?style=flat-square&logo=go&logoColor=white)](https://go.dev/)
[![Stars](https://img.shields.io/github/stars/luka515/Trojan-go?style=flat-square&color=38bdf8)](https://github.com/luka515/Trojan-go/stargazers)
[![License](https://img.shields.io/github/license/luka515/Trojan-go?style=flat-square)](https://github.com/luka515/Trojan-go)

**[简体中文](#简体中文)** · **[English](#english)** · **[Releases 下载](https://github.com/luka515/Trojan-go/releases)** · **[项目主页](https://luka515.github.io/Trojan-go/)**

</div>

---

## 简体中文

### 项目简介

**Trojan-Go Hardened** 是面向现代网络环境持续维护的 Trojan-Go 服务端安全加固分支。针对原版项目长期停更、老旧 Go 工具链 TLS 栈过时、无 SNI 扫段易暴露证书、ALPN 回落存在特征破绽等痛点，本项目在不修改任何线上协议规范的前提下，对服务端进行了全链路抗探测加固与部署体验重构。

* **100% 标准协议兼容**：不魔改任何客户端握手与帧格式，直接兼容 **Mihomo (Clash Meta)、Sing-box、Shadowrocket、v2rayN、Stash** 等全主流客户端。
* **纯服务端单二进制**：内置 ACME 自动证书签发与拟态伪装回落站，无需额外安装 Nginx、Caddy 或 `acme.sh`。

---

### 核心特性

* **现代 TLS 与工具链基线（Go 1.27.5）**
  * 基于 **Go 1.27.5** 构建，默认支持现代 TLS 1.3 与 **`X25519MLKEM768` 后量子混合密钥交换**，全仓通过 `go test -race` 并发竞态验证。
* **抗主动探测与防资产测绘**
  * **严格 SNI 证书守卫**：无 SNI（IP 直连全网扫段）或域名不匹配时直接拒绝 TLS 握手，防止真实域名证书被测绘平台关联；支持域名大小写/末尾点号归一化与 `SIGHUP` 证书原子热重载。
  * **首包逐字节流式快筛**：替换原版定长阻塞读取，逐字节校验前 56 位小写十六进制与 `CRLF`，非法首包毫秒级转交回落站；密码哈希采用恒定时间比对（`subtle.ConstantTimeCompare`）。
* **高拟态双栈回落与指纹弱化**
  * **ALPN `h2` / `http/1.1` 真双栈回落**：外层默认协商 `["h2", "http/1.1"]`，内置回落站原生支持 HTTP/1.1 与明文 HTTP/2（`h2c`），消除“协商出 h2 却按 HTTP/1.1 报错”的明显破绽。
  * **Nginx 风格拟态与超时防护**：替换 Go 默认错误响应头与 404 文本为常规 Nginx HTML 错误页，补齐 `ReadTimeout`、`WriteTimeout` 与 `MaxHeaderBytes` 防慢速探测保护。
  * **前 16 KiB 下行流量随机记录切分**：认证后前 16 KiB 窗口内对大于 1 KB 的突发下行数据按 **256–960 字节**随机切分写入，弱化内层 TLS 握手突发包长特征；超过阈值后恢复 32 KiB `sync.Pool` 缓冲池直通。
* **连接性能与传输调优**
  * 入站 TCP 连接默认启用 `TCP_NODELAY` 与 `KeepAlive`，默认开启 TLS Session Ticket，转发结束采用 `CloseWrite()` 半关闭排空机制避免截断尾包。
* **开箱即用的运维工具**
  * 服务端新增 `-print-link`（支持搭配 `-public-host`）命令行参数，一键打印标准 `trojan://` 分享链接与 **Mihomo** 配置片段。

---

### 快速开始

#### 1. 零依赖一键脚本（推荐）

支持 Linux `amd64` / `arm64`，自动下载官方校验二进制、调用内置 ACME 签发证书、配置伪装回落站与 systemd 服务，支持交互式与无交互式部署：

```bash
bash <(curl -fsSL https://raw.githubusercontent.com/luka515/Trojan-go/master/install.sh)
```

常用运维子命令（支持重复调用同一脚本执行）：

```bash
# 平滑升级至最新 Release 版本
bash <(curl -fsSL [https://raw.githubusercontent.com/luka515/Trojan-go/master/install.sh](https://raw.githubusercontent.com/luka515/Trojan-go/master/install.sh)) upgrade

# 重新打印当前节点的 trojan:// 链接与客户端配置
bash <(curl -fsSL [https://raw.githubusercontent.com/luka515/Trojan-go/master/install.sh](https://raw.githubusercontent.com/luka515/Trojan-go/master/install.sh)) link

# 彻底卸载服务与配置文件
bash <(curl -fsSL [https://raw.githubusercontent.com/luka515/Trojan-go/master/install.sh](https://raw.githubusercontent.com/luka515/Trojan-go/master/install.sh)) uninstall
```

#### 2. 手动下载二进制与打印配置

从 [Releases 页面](https://github.com/luka515/Trojan-go/releases) 下载对应架构的静态编译包（含 `checksums.txt` SHA256 校验文件），解压后可直接运行：

```bash
# 启动服务端
./trojan-go -config /etc/trojan-go/config.json

# 一键输出标准 trojan:// 链接与 Mihomo 配置片段
./trojan-go -config /etc/trojan-go/config.json -print-link -public-host your.domain.com
```

---

### 客户端配置建议

任意支持标准 Trojan 协议的客户端均可直连。以下为 **Mihomo (Clash Meta)** 推荐片段，建议开启浏览器 TLS 指纹伪装：

```yaml
proxies:
  - name: "Trojan-Go-Hardened"
    type: trojan
    server: your.domain.com
    port: 443
    password: "your-strong-password"
    sni: your.domain.com
    udp: true
    skip-cert-verify: false
    client-fingerprint: chrome
```

---

### 版本演进

| 版本 | 核心里程碑 |
| :--- | :--- |
| **`v1.2.0`** | 性能与隐身进阶：升级 **SWR + Singleflight** 零依赖 DNS 缓存与局部淘汰；新增 Linux 服务端 **TCP Fast Open**（`tcp.fast_open`，受限环境自动降级）；`install.sh` 集成自适应内核调优（BBR + `fq` + `TFO=3` + 按内存分档缓冲）；强化内置反代回落（剥离 `X-Forwarded-*`/`Via`/`X-Powered-By`、重写 `Origin`/`Referer`/3xx `Location`、对齐 Nginx 65s 超时）与回落优雅半关闭；消除 UDP 热路径逐包堆分配。 |
| **`v1.1.0`** | 升级至 **Go 1.27.5**；落地严格 SNI 证书守卫、首包流式快筛与恒定时间比对、ALPN `h2`/`http/1.1`（`h2c`）双栈回落、Nginx 错误页拟态、前 16 KiB 下行随机切分器、TCP 半关闭优化、`-print-link` 与零依赖 `install.sh` 一键脚本。 |
| **`v1.0.0`** | 脱离历史陈旧依赖，重构现代 Go 构建基线与 GitHub Actions 自动化多平台发版流水线，恢复长期可维护状态。 |

---

### 免责声明

本项目仅供网络协议研究、安全测试及合法合规的私有网络通信使用，请自觉遵守部署地及所在国家/地区的相关法律法规。

---

## English

### Overview

**Trojan-Go Hardened** is an actively maintained, server-side hardened edition of Trojan-Go built for modern network environments. While keeping the wire protocol **100% standard and unmodified**, this project overhauls the server with Go 1.27.5, active-probing defenses, realistic dual-stack HTTP fallback, and zero-dependency deployment.

* **Zero Protocol Modifications**: Works out of the box with all mainstream Trojan clients (**Mihomo / Clash Meta, Sing-box, Shadowrocket, v2rayN, Stash**, etc.).
* **Single Static Binary**: Built-in ACME certificate automation and realistic fallback server — no Nginx, Caddy, or `acme.sh` required.

---

### Key Features

* **Modern Go 1.27.5 & TLS Baseline**
  * Compiled with **Go 1.27.5**, enabling modern TLS 1.3 security fixes and **`X25519MLKEM768` post-quantum hybrid key exchange** by default. Full test suite verified under `go test -race`.
* **Active Probing & Scanning Defenses**
  * **Strict SNI Guard**: Rejects TLS handshakes with missing SNI (bare-IP internet scans) or mismatched hostnames to prevent certificate-to-domain correlation. Includes case/trailing-dot normalization and atomic `SIGHUP` certificate hot-reloading.
  * **Streaming First-Packet Fast-Path**: Replaces fixed-length blocking reads with byte-by-byte validation of the 56-character lowercase hex prefix + `CRLF`, routing invalid traffic to the fallback server within milliseconds. Password hashes are verified via `subtle.ConstantTimeCompare`.
* **Dual-Stack Fallback & Fingerprint Mitigation**
  * **True ALPN `h2` & `http/1.1` Fallback**: Advertises `["h2", "http/1.1"]` and dispatches non-Trojan traffic to a built-in fallback server supporting both HTTP/1.1 and cleartext HTTP/2 (`h2c`), eliminating protocol-mismatch errors on HTTP/2 probes.
  * **Nginx Error Mimicry & Timeouts**: Replaces Go's default plain-text 404 responses with standard Nginx-style HTML error pages, paired with `ReadTimeout`, `WriteTimeout`, and `MaxHeaderBytes` hardening.
  * **First-16 KiB Downstream Random Record Splitter**: Randomly splits downstream bursts larger than 1 KB into **256–960 byte** TLS records during the first 16 KiB window to soften inner-TLS handshake size patterns, then switches to zero-overhead 32 KiB `sync.Pool` forwarding.
* **Transport Tuning & CLI Ergonomics**
  * Enables `TCP_NODELAY`, `KeepAlive`, TLS Session Tickets, and clean TCP half-close draining (`CloseWrite()`).
  * Built-in `-print-link` flag (with optional `-public-host`) to print standard `trojan://` URIs and ready-to-use **Mihomo** config snippets directly from the server binary.

---

### Quick Start

#### 1. Zero-Dependency One-Click Script (Recommended)

Supports Linux `amd64` / `arm64`. Automatically downloads verified release binaries, provisions TLS certificates via built-in ACME, configures the fallback site, and registers a systemd service (interactive and non-interactive modes supported):

```bash
bash <(curl -fsSL [https://raw.githubusercontent.com/luka515/Trojan-go/master/install.sh](https://raw.githubusercontent.com/luka515/Trojan-go/master/install.sh))
```

Management subcommands:

```bash
# Upgrade to the latest GitHub Release
bash <(curl -fsSL [https://raw.githubusercontent.com/luka515/Trojan-go/master/install.sh](https://raw.githubusercontent.com/luka515/Trojan-go/master/install.sh)) upgrade

# Print current trojan:// share link and client snippet
bash <(curl -fsSL [https://raw.githubusercontent.com/luka515/Trojan-go/master/install.sh](https://raw.githubusercontent.com/luka515/Trojan-go/master/install.sh)) link

# Uninstall service and remove configuration files
bash <(curl -fsSL [https://raw.githubusercontent.com/luka515/Trojan-go/master/install.sh](https://raw.githubusercontent.com/luka515/Trojan-go/master/install.sh)) uninstall
```

#### 2. Manual Binary Usage

Download prebuilt static binaries and `checksums.txt` from the [Releases page](https://github.com/luka515/Trojan-go/releases):

```bash
# Run the server
./trojan-go -config /etc/trojan-go/config.json

# Print trojan:// URI and Mihomo snippet
./trojan-go -config /etc/trojan-go/config.json -print-link -public-host your.domain.com
```

---

### Client Configuration Example

Standard Trojan clients connect directly without plugins. Below is a recommended **Mihomo (Clash Meta)** snippet:

```yaml
proxies:
  - name: "Trojan-Go-Hardened"
    type: trojan
    server: your.domain.com
    port: 443
    password: "your-strong-password"
    sni: your.domain.com
    udp: true
    skip-cert-verify: false
    client-fingerprint: chrome
```

---

### Changelog Highlights

| Release | Summary |
| :--- | :--- |
| **`v1.2.0`** | Performance & stealth release: added zero-dependency **SWR + Singleflight** DNS cache with partial LRU eviction; Linux server **TCP Fast Open** (`tcp.fast_open` with safe fallback); adaptive kernel tuning in `install.sh` (BBR + `fq` + `TFO=3` + memory-tiered buffers); stealth reverse-proxy fallback (stripping `X-Forwarded-*`/`Via`/`X-Powered-By`, rewriting `Origin`/`Referer`/3xx `Location`, 65s Nginx idle alignment) with graceful half-close; eliminated per-packet UDP hot-path allocations. |
| **`v1.1.0`** | Upgraded to **Go 1.27.5**; added strict SNI guard, streaming first-packet validation with constant-time hash comparison, dual-stack `h2`/`http/1.1` (`h2c`) fallback, Nginx-style error pages, first-16 KiB downstream random TLS record splitting, TCP half-close tuning, `-print-link`, and zero-dependency `install.sh`. |
| **`v1.0.0`** | Modernized Go build baseline, cleaned up legacy dependencies, and established automated multi-platform GitHub Actions release pipelines. |

---

### Disclaimer

This project is intended for network protocol research, security testing, and lawful private networking only. Users are responsible for complying with all applicable local laws and regulations.
