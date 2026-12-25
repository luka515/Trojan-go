# Trojan-Go（安全加固维护版）

基于 [`p4gefau1t/trojan-go`](https://github.com/p4gefau1t/trojan-go) 持续维护与深度加固的现代 Go 语言分支。

本项目**严格遵循标准 Trojan 线缆协议**，不引入破坏兼容性的私有扩展帧，现役主流客户端与通用内核（**Shadowrocket、Mihomo / Clash Verge Rev / FlClash、sing-box、v2rayN、Stash** 等）均可使用标准 `trojan://` 链接直接连接。

- **当前版本**：`v1.1.0`（基于 **Go 1.27.5** 构建）
- **预编译下载**：[GitHub Releases](https://github.com/luka515/Trojan-go/releases)（`linux-amd64` / `linux-arm64` / `darwin-arm64`，附带 `checksums.txt` SHA-256 校验）
- **技术变更明细**：参见 [OPTIMIZATION_CHANGELOG.md](./OPTIMIZATION_CHANGELOG.md)

---

## 版本更新历史

> 按版本号倒序记录历次发布的核心改进，后续版本持续追加。

### v1.1.0 — 抗主动探测深化、双栈回落与 Go 1.27 升级

- **工具链与现代 TLS 默认参数**：升级至 **Go 1.27.5**（标准库默认支持 `X25519MLKEM768` 后量子混合密钥交换）；服务端默认启用 TLS Session Ticket（`ssl.reuse_session: true`）与双栈 `ALPN: ["h2", "http/1.1"]`（启用 WebSocket 时自动收敛为 `http/1.1`）。
- **严格 SNI 证书守卫**：修复空 `CommonName`（纯 SAN）证书在收到无 SNI 握手时触发空字符串相等而泄露真实证书的问题；增加域名大小写与末尾点号归一化比对，直接拦截全网 IP 无 SNI 扫段及错域名探测。
- **首包流式快筛与恒定时间鉴权**：纯 Trojan 模式跳过多余的 TLS 层 HTTP 预读，逐字节校验前 58 字节（56 位小写十六进制 SHA224 + `CRLF`），遇到短 HTTP 探测包或 `HTTP/2` 前言（`PRI *`）立即毫秒级无损回落；内存密码校验改用 `subtle.ConstantTimeCompare`。
- **内置伪装站 `h2c` 双栈与 Nginx 拟态**：内置 `fallback_server` 基于 Go 标准库 `http.Protocols` 原生支持 **HTTP/1.1 + 明文 HTTP/2（`h2c`）** 回落；使用 Nginx 风格 HTML `403 / 404 / 405 / 502` 错误页替换 Go 默认 19 字节纯文本 `404`，并补齐读写与请求头大小限制。
- **前 16KiB 下行随机记录切分与半关闭**：服务端对每条新隧道连接的前 16KiB 下行窗口内大于 1KiB 的突发数据（如内层 TLS 握手证书链）按 `256–960` 字节随机切分写入，超出 16KiB 自动恢复 32KiB 缓冲池直通；支持透明流 `CloseWrite()` 半关闭排空，入站 TCP 默认启用 `TCP_NODELAY` 与 `KeepAlive`。
- **开箱体验与 CI 质量**：新增 `-print-link`（可选 `-public-host`）一键输出标准 `trojan://` 分享链接与 Mihomo 配置片段；测试证书改为运行时动态生成并修复上游单元测试竞态，精简为 `Test` 与 `Build and Release` 双工作流并在构建时注入版本号与 Commit ID。

### v1.0.0 — 安全漏洞修复、高并发调优与全服务器通用化

- **高危漏洞修复与抗攻击加固**：
  - 修复域名长度 `uint8` 溢出及非法端口解析导致的远程 DoS Panic，修复 SOCKS5 / Freedom 畸形短 UDP 包越界崩溃及 UDP 会话超时硬编码问题。
  - 修复 Trojan 鉴权 TCP 分包误拒与头部解析失败导致的在线 IP 额度泄漏，补齐两处 `CRLF` 校验与 `auth_timeout`（默认 15s）。
  - 修复 TLS 服务端加密私钥解密判断写反、文件读取失败导致 `checkKeyPairLoop` CPU 100% 空转与密码套件校验死代码；强制最低 **TLS 1.2** 并增加握手超时（`handshake_timeout`，默认 15s）。
- **高并发性能与资源泄漏治理**：
  - 引入 32KiB（TCP）与 8KiB（UDP/协议头）分级 `sync.Pool` 缓冲池，保留 Linux `splice` 零拷贝快路径并消除 UDP 转发高频内存分配。
  - 全面升级为 Go 类型安全原子操作（`atomic.Uint64` / `atomic.Int32`），消除 32 位 ARM/MIPS 设备内存对齐崩溃；修复限速器持锁等待死锁、上下行限速互斥与流量重置下溢。
  - 治理 MySQL 连接池与 `rows.Close()` 泄漏，补齐 WebSocket / Mux / Adapter / TLS / Freedom 握手失败连接关闭与超时防护。
- **全服务器通用化与隐蔽增强**：
  - 内置完整 IPv4/IPv6 私网、回环、链路本地、CGNAT 与保留网段屏蔽（含 `::ffff:` 映射还原）：支持 `tcp.block_private` 出站防 SSRF 与 DNS Rebinding，同时 `router` 的 `geoip:private` 规则摆脱对外部 `geoip.dat` 的依赖。
  - 出站支持 **RFC 8305 Happy Eyeballs** 双栈交错竞速与带 60s TTL 缓存的备用 DNS（默认 `1.1.1.1:53` / `8.8.8.8:53`，支持 `tcp.dns_servers` 自定义）。
- **内置可选运维组件与扩展特性**：
  - 新增可选内置伪装回落站（`fallback_server`，支持 `static` 与 `reverse_proxy` 模式）。
  - 新增可选内置 **ACME** 自动签发与续签证书（`ssl.acme`，支持 TLS-ALPN-01 / HTTP-01），并支持 Linux/macOS 下通过 `kill -HUP <pid>`（`SIGHUP`）无中断热重载证书。
  - 新增可选回落 **PROXY Protocol v1** 透传真实来访 IP（`fallback_proxy_protocol`）、可选握手随机填充（`padding`，默认关闭以保持通用客户端兼容）与 Prometheus `/metrics`、`/healthz`、可选 `pprof` 监控端点。
  - 升级 `utls` 并扩展客户端浏览器指纹支持（`chrome` / `firefox` / `safari` / `edge` / `ios` / `android` / `360` / `qq` / `randomized` 等），全面清理废弃标准库调用并配置 GitHub Actions 多平台自动化发布。

---

## 快速部署（Linux 服务端）

### 1. 下载对应架构预编译包并校验

```bash
cd /tmp
ARCH=$( [ "$(uname -m)" = "aarch64" ] && echo "arm64" || echo "amd64" )
curl -fLO "https://github.com/luka515/Trojan-go/releases/download/v1.1.0/trojan-go-linux-${ARCH}.tar.gz"
curl -fLO "https://github.com/luka515/Trojan-go/releases/download/v1.1.0/checksums.txt"

grep "trojan-go-linux-${ARCH}.tar.gz" checksums.txt | sha256sum -c -
tar -xzf "trojan-go-linux-${ARCH}.tar.gz"
sudo install -m 0755 /tmp/trojan-go /usr/bin/trojan-go
rm -f /tmp/trojan-go "/tmp/trojan-go-linux-${ARCH}.tar.gz" /tmp/checksums.txt

trojan-go -version
```

### 2. 准备配置文件（`/etc/trojan-go/config.json`）

以下为**单二进制零依赖推荐配置**（开启内置 `h2c + http/1.1` 伪装回落站与防 SSRF 拦截；完整可选字段如 `acme`、`fallback_proxy_protocol`、`metrics` 等见 [`example/server-optimized.json`](./example/server-optimized.json)）：

```json
{
  "run_type": "server",
  "local_addr": "0.0.0.0",
  "local_port": 443,
  "remote_addr": "127.0.0.1",
  "remote_port": 8080,
  "password": [
    "请替换为你的高强度随机密码"
  ],
  "auth_timeout": 15,
  "tcp": {
    "no_delay": true,
    "keep_alive": true,
    "block_private": true,
    "dns_servers": [
      "1.1.1.1:53",
      "8.8.8.8:53"
    ]
  },
  "fallback_server": {
    "enabled": true,
    "listen_addr": "127.0.0.1:8080",
    "mode": "static",
    "static_dir": "",
    "server_header": "nginx/1.24.0"
  },
  "ssl": {
    "cert": "/etc/trojan-go/fullchain.cer",
    "key": "/etc/trojan-go/private.key",
    "sni": "your-domain-name.com",
    "alpn": [
      "h2",
      "http/1.1"
    ],
    "reuse_session": true,
    "handshake_timeout": 15,
    "fallback_port": 8080
  },
  "metrics": {
    "enabled": false,
    "addr": "127.0.0.1:9090"
  }
}
```

> **部署提示**：
> - **接外置 Nginx / Caddy**：若后端回落端口仅开启普通 HTTP/1.1（未开启明文 `h2c`），请将 `ssl.alpn` 设为 `["http/1.1"]`；若后端开启了 PROXY Protocol，可启用 `fallback_proxy_protocol: true` 透传真实客户端 IP。
> - **免手动管理证书**：可将 `ssl.acme.enabled` 设为 `true` 并填写 `domains` 与 `email`，程序会在 443 端口通过 TLS-ALPN-01 自动签发并续签证书；若使用外部 `acme.sh` / `certbot`，续签后执行 `kill -HUP $(pidof trojan-go)` 即可无中断热重载证书。

### 3. 配置 `systemd` 后台运行

将 [`example/trojan-go.service`](./example/trojan-go.service) 复制到 `/etc/systemd/system/trojan-go.service` 后启动：

```bash
sudo systemctl daemon-reload
sudo systemctl enable --now trojan-go
sudo systemctl status trojan-go --no-pager
```

### 4. 一键生成客户端分享链接

```bash
trojan-go -config /etc/trojan-go/config.json -print-link
```

若实际连接的公网域名/IP 与 `ssl.sni` 不同，可追加 `-public-host 你的公网地址`。客户端建议配合开启浏览器 TLS 指纹（如 `client-fingerprint: chrome`）。

---

## 从源码编译与测试

需要 **Go 1.27.5** 或更高版本：

```bash
git clone https://github.com/luka515/Trojan-go.git
cd Trojan-go

# 编译当前平台完整版
CGO_ENABLED=0 go build -tags "full" -trimpath -ldflags="-s -w" -o trojan-go .

# 运行全仓竞态单元测试
SHADOWSOCKS_SF_CAPACITY="-1" go test -race $(go list ./... | grep -v '/common/geodata')
```

---

## 致谢与许可

本项目基于 [p4gefau1t/trojan-go](https://github.com/p4gefau1t/trojan-go) 与 [trojan-gfw/trojan](https://github.com/trojan-gfw/trojan) 协议规范构建，沿用 **GNU General Public License v3.0（GPL-3.0）** 开源协议。
