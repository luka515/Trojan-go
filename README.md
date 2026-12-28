# Trojan-Go (Modern Hardened Fork)

[![Release](https://img.shields.io/github/v/release/luka515/Trojan-go?style=flat-square)](https://github.com/luka515/Trojan-go/releases)
[![Go Version](https://img.shields.io/badge/Go-1.27.5-00ADD8?style=flat-square&logo=go)](https://go.dev/)
[![Test](https://github.com/luka515/Trojan-go/actions/workflows/test.yml/badge.svg)](https://github.com/luka515/Trojan-go/actions/workflows/test.yml)
[![Build and Release](https://github.com/luka515/Trojan-go/actions/workflows/custom-release.yml/badge.svg)](https://github.com/luka515/Trojan-go/actions/workflows/custom-release.yml)
[![License](https://img.shields.io/github/license/luka515/Trojan-go?style=flat-square)](LICENSE)

[简体中文](#简体中文) | [English](#english)

> **最后更新 / Last Updated：** `2026-12-28 12:45 (UTC+8)` · 当前最新版本 **`v1.2.0`**

---

<a id="简体中文"></a>
## 简体中文

本项目是基于原版 [p4gefau1t/trojan-go](https://github.com/p4gefau1t/trojan-go) 的长期维护与深度增强分支。在保持与主流 Trojan 客户端（Mihomo / Clash / Sing-box / Shadowrocket / v2rayN 等）100% 协议兼容的前提下，完成了现代 Go 工具链升级、高并发性能优化、主动探测对抗加固与零依赖一键部署体系建设。

### 核心特性

* **现代构建基线与全自动发布**
  * 升级至 **Go 1.27.5**，移除历史陈旧依赖，开启 `-tags "full" -trimpath -ldflags "-s -w"` 精简编译。
  * GitHub Actions 自动构建 `linux/amd64`、`linux/arm64`、`darwin/arm64` 预编译产物并附带 `checksums.txt`（SHA256）。
* **传输性能与低抖动优化（`v1.2.0` 新增）**
  * **SWR + Singleflight 零依赖 DNS 缓存**：支持 Stale-While-Revalidate 后台静默续期、并发回源合并与 25% 局部 LRU 淘汰，配合 RFC 8305 Happy Eyeballs 双栈竞速。
  * **Linux 服务端 TCP Fast Open**：支持 `tcp.fast_open` 监听选项，在容器或受限内核环境下自动安全降级。
  * **自适应内核网络调优**：一键脚本自动配置 `BBR` + `fq`、`tcp_slow_start_after_idle=0`、`tcp_notsent_lowat=16384`、`tcp_fastopen=3`，并按物理内存分档设置收发缓冲上限（支持 `SKIP_SYSCTL=1` 跳过）。
  * **UDP 热路径零分配优化**：消除逐包堆内存分配与热路径日志格式化开销，提升 QUIC / UDP 转发效率。
* **隐身拟态与主动探测防护**
  * **严格 SNI 证书守卫与首包流式快筛**：恒定时间密码哈希比对，非法探测毫秒级回落。
  * **ALPN `h2` / `http/1.1` 双栈伪装与隐身反代（`v1.2.0` 强化）**：内置 `h2c` 伪装站支持 `static` 与 `reverse_proxy` 模式；反代模式自动剥离 `X-Forwarded-*` / `Via` / `X-Powered-By` 特征头、重写 `Origin` / `Referer` 及 3xx `Location`、对齐 Nginx 65s 超时与错误页拟态，并支持回落连接优雅半关闭。
  * **前 16 KiB 下行随机切分器**：随机分散内层 TLS 握手阶段记录包长，降低流量指纹特征。
  * **内置 ACME（TLS-ALPN-01）**：无需 Nginx / Certbot 即可全自动申请与持久化续期证书。

---

### 一键部署与日常维护

支持 Debian / Ubuntu / CentOS / Rocky / AlmaLinux（`amd64` 与 `arm64`），全程零外部 Web 依赖：

```bash
# 1. 交互式一键部署（自动配置证书、内置伪装站、systemd 服务与内核调优）
bash <(curl -fsSL [https://raw.githubusercontent.com/luka515/Trojan-go/master/install.sh](https://raw.githubusercontent.com/luka515/Trojan-go/master/install.sh))

# 2. 平滑升级至最新 Release 版本（自动保留现有配置并刷新内核调优）
bash <(curl -fsSL [https://raw.githubusercontent.com/luka515/Trojan-go/master/install.sh](https://raw.githubusercontent.com/luka515/Trojan-go/master/install.sh)) upgrade

# 3. 查看节点分享链接与配置摘要
/usr/bin/trojan-go -config /etc/trojan-go/config.json -print-link

# 4. 彻底卸载（清理二进制、配置、证书缓存与内核调优文件）
bash <(curl -fsSL [https://raw.githubusercontent.com/luka515/Trojan-go/master/install.sh](https://raw.githubusercontent.com/luka515/Trojan-go/master/install.sh)) uninstall
```

**常用环境变量（非交互式静默部署）**

```bash
DOMAIN="node.example.com" PASSWORD="your-strong-password" PORT="443" \
  bash <(curl -fsSL [https://raw.githubusercontent.com/luka515/Trojan-go/master/install.sh](https://raw.githubusercontent.com/luka515/Trojan-go/master/install.sh))
```

| 环境变量 | 说明 | 默认值 |
| :--- | :--- | :--- |
| `DOMAIN` | 已解析到本机公网 IP 的域名（勿开 CDN 代理） | 交互输入 |
| `PASSWORD` | 节点连接密码 | 自动生成 24 位强随机密码 |
| `PORT` | 监听端口（使用内置 ACME 自动签发需为 `443`） | `443` |
| `EMAIL` | ACME 证书到期通知邮箱 | `admin@${DOMAIN}` |
| `SKIP_SYSCTL` | 设为 `1` 时跳过 `sysctl` 内核参数调优 | `0` |
| `FORCE_OVERWRITE` | 设为 `1` 时强制覆盖已有 `/etc/trojan-go/config.json` | `0` |

---

### 服务端配置参考（`v1.2.0`）

一键脚本会自动生成开箱即用的 `/etc/trojan-go/config.json`；如需开启隐身反代回落或自定义上游 DNS，可参考以下字段：

```json
{
  "run_type": "server",
  "local_addr": "0.0.0.0",
  "local_port": 443,
  "remote_addr": "127.0.0.1",
  "remote_port": 8080,
  "password": [
    "your-strong-password"
  ],
  "ssl": {
    "sni": "node.example.com",
    "alpn": ["h2", "http/1.1"],
    "fallback_addr": "127.0.0.1",
    "fallback_port": 8080
  },
  "tcp": {
    "no_delay": true,
    "keep_alive": true,
    "fast_open": true,
    "prefer_ipv4": false,
    "dns_servers": ["1.1.1.1:53", "8.8.8.8:53"]
  },
  "fallback_server": {
    "enabled": true,
    "listen_addr": "127.0.0.1:8080",
    "mode": "static",
    "reverse_proxy": "",
    "server_header": "nginx/1.24.0"
  }
}
```

> 如需启用隐身反向代理回落，只需将 `fallback_server.mode` 改为 `"reverse_proxy"` 并填写目标站点的 `reverse_proxy` URL（如 `"https://example.org"`），再执行 `systemctl restart trojan-go` 即可。

---

### 客户端配置示例（Clash / Mihomo）

```yaml
proxies:
  - name: "Trojan-Go-Node"
    type: trojan
    server: node.example.com
    port: 443
    password: "your-strong-password"
    sni: node.example.com
    udp: true
    tfo: true
    skip-cert-verify: false
    client-fingerprint: chrome
```

---

### 版本演进

| 版本 | 发布日期 | 核心里程碑 |
| :--- | :--- | :--- |
| **`v1.2.0`** | `2026-12-28` | 性能与隐身进阶：落地 **SWR + Singleflight** 零依赖 DNS 缓存与局部淘汰；新增 Linux 服务端 **TCP Fast Open**（`tcp.fast_open`，受限环境自动降级）；`install.sh` 集成自适应内核调优（BBR + `fq` + `TFO=3` + 按内存分档缓冲）；强化内置反代回落（剥离代理特征头、重写 `Origin`/`Referer`/3xx `Location`、对齐 Nginx 65s 超时）与优雅半关闭；消除 UDP 热路径逐包堆分配；修复 TLS 层关闭时的底层退出竞态。 |
| **`v1.1.0`** | `2026-12-25` | 升级至 **Go 1.27.5**；落地严格 SNI 证书守卫、首包流式快筛与恒定时间比对、ALPN `h2`/`http/1.1`（`h2c`）双栈回落、Nginx 错误页拟态、前 16 KiB 下行随机切分器、TCP 半关闭优化、`-print-link` 与零依赖 `install.sh` 一键脚本。 |
| **`v1.0.0`** | `2026-12-23` | 脱离历史陈旧依赖，重构现代 Go 构建基线与 GitHub Actions 自动化多平台发版流水线，恢复长期可维护状态。 |

---

### 免责声明

本项目仅供网络协议研究、安全测试及合法合规的私有网络通信使用，请自觉遵守部署地及所在国家/地区的相关法律法规。

---

<a id="english"></a>
## English

> **Last Updated:** `2026-12-28 12:45 (UTC+8)` · Latest Release: **`v1.2.0`**

A modernized, actively maintained fork of [p4gefau1t/trojan-go](https://github.com/p4gefau1t/trojan-go), preserving 100% wire compatibility with mainstream Trojan clients (Mihomo, Clash, Sing-box, Shadowrocket, v2rayN) while introducing a modern Go toolchain, low-jitter performance upgrades, stealth fallback hardening, and a zero-dependency deployment script.

### Key Highlights

* **Modern Toolchain & Automated Releases**
  * Built on **Go 1.27.5** with `-tags "full" -trimpath -ldflags "-s -w"`.
  * Automated GitHub Actions builds for `linux/amd64`, `linux/arm64`, and `darwin/arm64` with SHA256 `checksums.txt`.
* **Performance & Kernel Tuning (`v1.2.0`)**
  * **SWR + Singleflight DNS Cache**: Zero-dependency stale-while-revalidate refresh, concurrent query coalescing, 25% partial LRU eviction, and RFC 8305 Happy Eyeballs dual-stack racing.
  * **Linux Server TCP Fast Open**: Configurable via `tcp.fast_open` with graceful degradation on restricted kernels/containers.
  * **Adaptive Kernel Tuning**: `install.sh` automatically configures `BBR` + `fq`, `tcp_slow_start_after_idle=0`, `tcp_notsent_lowat=16384`, `tcp_fastopen=3`, and memory-tiered socket buffers (opt out via `SKIP_SYSCTL=1`).
  * **Allocation-Free UDP Hot Path**: Eliminated per-packet heap allocations and hot-path debug formatting for smoother QUIC/UDP relay.
* **Stealth Fallback & Hardening**
  * **Strict SNI Guard & Streaming First-Packet Validation**: Constant-time hash verification with fast fallback on invalid probes.
  * **Dual-Stack `h2`/`http/1.1` (`h2c`) Decoy & Stealth Reverse Proxy (`v1.2.0`)**: Built-in fallback server supporting `static` and `reverse_proxy` modes; strips `X-Forwarded-*` / `Via` / `X-Powered-By`, rewrites `Origin` / `Referer` and 3xx `Location`, aligns with Nginx 65s idle timeouts and error pages, and supports graceful TCP half-close.
  * **Early 16 KiB Downstream Record Shaping**: Randomizes inner TLS handshake record sizes to reduce traffic fingerprinting.
  * **Built-in ACME (`TLS-ALPN-01`)**: Automatic certificate issuance and renewal with zero external web server dependencies.

---

### Quick Deploy & Maintenance

```bash
# 1. Interactive one-click installation
bash <(curl -fsSL [https://raw.githubusercontent.com/luka515/Trojan-go/master/install.sh](https://raw.githubusercontent.com/luka515/Trojan-go/master/install.sh))

# 2. Lossless upgrade to the latest Release
bash <(curl -fsSL [https://raw.githubusercontent.com/luka515/Trojan-go/master/install.sh](https://raw.githubusercontent.com/luka515/Trojan-go/master/install.sh)) upgrade

# 3. Print share link & node summary
/usr/bin/trojan-go -config /etc/trojan-go/config.json -print-link

# 4. Complete uninstall
bash <(curl -fsSL [https://raw.githubusercontent.com/luka515/Trojan-go/master/install.sh](https://raw.githubusercontent.com/luka515/Trojan-go/master/install.sh)) uninstall
```

**Non-Interactive Deployment**

```bash
DOMAIN="node.example.com" PASSWORD="your-strong-password" PORT="443" \
  bash <(curl -fsSL [https://raw.githubusercontent.com/luka515/Trojan-go/master/install.sh](https://raw.githubusercontent.com/luka515/Trojan-go/master/install.sh))
```

---

### Client Configuration Example (Clash / Mihomo)

```yaml
proxies:
  - name: "Trojan-Go-Node"
    type: trojan
    server: node.example.com
    port: 443
    password: "your-strong-password"
    sni: node.example.com
    udp: true
    tfo: true
    skip-cert-verify: false
    client-fingerprint: chrome
```

---

### Changelog Highlights

| Release | Date | Summary |
| :--- | :--- | :--- |
| **`v1.2.0`** | `2026-12-28` | Performance & stealth release: added zero-dependency **SWR + Singleflight** DNS cache with partial LRU eviction; Linux server **TCP Fast Open** (`tcp.fast_open` with safe fallback); adaptive kernel tuning in `install.sh` (BBR + `fq` + `TFO=3` + memory-tiered buffers); stealth reverse-proxy fallback (stripping `X-Forwarded-*`/`Via`/`X-Powered-By`, rewriting `Origin`/`Referer`/3xx `Location`, 65s Nginx idle alignment) with graceful half-close; eliminated per-packet UDP hot-path allocations; fixed TLS server shutdown race. |
| **`v1.1.0`** | `2026-12-25` | Upgraded to **Go 1.27.5**; added strict SNI guard, streaming first-packet validation with constant-time hash comparison, dual-stack `h2`/`http/1.1` (`h2c`) fallback, Nginx-style error pages, first-16 KiB downstream random TLS record splitting, TCP half-close tuning, `-print-link`, and zero-dependency `install.sh`. |
| **`v1.0.0`** | `2026-12-23` | Modernized Go build baseline, cleaned up legacy dependencies, and established automated multi-platform GitHub Actions release pipelines. |

---

### Disclaimer

This project is intended for network protocol research, security testing, and lawful private networking only. Users are responsible for complying with all applicable local laws and regulations.
