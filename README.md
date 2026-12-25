# Trojan-Go（安全加固维护版）

基于 [`p4gefau1t/trojan-go`](https://github.com/p4gefau1t/trojan-go) 持续维护与深度加固的现代 Go 语言分支。

本项目**严格遵循标准 Trojan 线缆协议**，不引入破坏兼容性的私有扩展帧，现役主流客户端与通用内核（**Shadowrocket、Mihomo / Clash Verge Rev / FlClash、sing-box、v2rayN、Stash** 等）均可使用标准 `trojan://` 链接直接连接。

- **最新版本**：`v1.1.0`（基于 **Go 1.27.5** 构建）
- **预编译二进制下载**：[GitHub Releases](https://github.com/luka515/Trojan-go/releases)（支持 `linux-amd64`、`linux-arm64`、`darwin-arm64`，附带 `checksums.txt` SHA-256 校验）
- **完整更新日志**：参见 [OPTIMIZATION_CHANGELOG.md](./OPTIMIZATION_CHANGELOG.md)

---

## 核心特性与加固亮点

### 安全加固与抗主动探测
- **严格 SNI 证书守卫**：默认校验 TLS 握手 SNI 并进行大小写与末尾点号归一化；拦截无 SNI 的全网 IP 直连扫段及错误域名探测，防止服务端真实域名证书泄露。
- **首包流式快筛 + 恒定时间鉴权**：替换定长阻塞读取，逐字节校验前 58 字节（56 位小写十六进制 SHA224 + `CRLF`），遇到短 HTTP 探测包或 `HTTP/2` 前言（`PRI *`）立即毫秒级无损回落；内存密码校验采用 `subtle.ConstantTimeCompare`。
- **现代 TLS 1.3 默认参数**：基于 Go 1.27.5 标准库默认支持 `X25519MLKEM768` 后量子混合密钥交换，默认开启 TLS Session Ticket（`reuse_session: true`）与 `["h2", "http/1.1"]` 双栈 ALPN。
- **内置防 SSRF 与漏洞修复**：内置完整 IPv4/IPv6 私网与保留 CIDR 网段拦截（`tcp.block_private`），同时无需外部 `geoip.dat` 即可使用 `geoip:private` 规则；已修复原版域名长度溢出 DoS、畸形短 UDP 包越界崩溃及限速死锁问题。

### 伪装回落与性能调优
- **内置零依赖双栈伪装站（`fallback_server`）**：无需额外部署 Nginx/Caddy，原生支持 **HTTP/1.1 与明文 HTTP/2（`h2c`）** 回落，支持 `static`（内置页或自定义静态目录）与 `reverse_proxy`（反代真实站点）两种模式，内置 Nginx 风格 HTML `403/404/405/502` 错误页与慢速请求超时保护。
- **前 16KiB 下行记录随机切分**：服务端在每条隧道连接的前 16KiB 下行窗口内，对大于 1KiB 的突发数据块（如内层 TLS 握手证书链）按 `256–960` 字节随机切分写入，超出 16KiB 自动恢复 32KiB 缓冲池直通转发，客户端完全透明无感。
- **高并发网络优化**：32KiB/8KiB 分级 `sync.Pool` 缓冲复用、入站/出站默认启用 `TCP_NODELAY` 与 `KeepAlive`、透明流 `CloseWrite()` 半关闭排空、RFC 8305 Happy Eyeballs 双栈出站竞速与带 60s TTL 缓存的备用 DNS。

### 开箱即用的运维体验
- **一键导出客户端配置**：新增 `-print-link` 命令行参数，直接读取服务端配置文件输出通用 `trojan://` 分享链接与 Mihomo / Clash 节点片段。
- **免中断证书管理**：支持通过 `kill -HUP <pid>`（`SIGHUP`）无中断热重载证书，并内置可选 **ACME（TLS-ALPN-01 / HTTP-01）** 自动签发与续签。
- **可观测性**：内置可选轻量 HTTP 监控端点（默认仅监听 `127.0.0.1:9090`），提供 `/metrics`（Prometheus 格式）、`/healthz` 健康检查与可选 `pprof`。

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

以下为**单二进制零依赖推荐配置**（开启内置 `h2c + http/1.1` 伪装回落站与防 SSRF 拦截；完整可选字段见 [`example/server-optimized.json`](./example/server-optimized.json)）：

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

> **提示**：
> - 若回落到**本机外置 Nginx / Caddy** 且后端监听端口仅开启普通 HTTP/1.1（未开启明文 `h2c`），请将 `ssl.alpn` 设为 `["http/1.1"]`，避免浏览器协商 `h2` 后回落返回 `400`。
> - 如需免去手动申请证书，可将 `ssl.acme.enabled` 设为 `true` 并填写 `domains` 与 `email`，程序将在 443 端口通过 TLS-ALPN-01 自动签发并续签证书。

### 3. 配置 `systemd` 后台运行

将 [`example/trojan-go.service`](./example/trojan-go.service) 放入 `/etc/systemd/system/trojan-go.service` 后启用服务：

```bash
sudo systemctl daemon-reload
sudo systemctl enable --now trojan-go
sudo systemctl status trojan-go --no-pager
```

后续使用 `acme.sh` 或 `certbot` 续签证书后，可执行 `kill -HUP $(pidof trojan-go)` 无中断重载证书。

### 4. 一键生成客户端导入链接

```bash
trojan-go -config /etc/trojan-go/config.json -print-link
```

若服务端配置中的 `sni` 与实际连接的公网地址不同，可附加 `-public-host 你的公网域名或IP` 覆盖节点地址。客户端建议同步启用浏览器 TLS 指纹（如 `client-fingerprint: chrome`）。

---

## 从源码编译

需要 **Go 1.27.5** 或更高版本：

```bash
git clone https://github.com/luka515/Trojan-go.git
cd Trojan-go

# 编译当前平台完整版
CGO_ENABLED=0 go build -tags "full" -trimpath -ldflags="-s -w" -o trojan-go .

# 运行竞态单元测试
SHADOWSOCKS_SF_CAPACITY="-1" go test -race $(go list ./... | grep -v '/common/geodata')
```

---

## 致谢与许可

本项目基于 [p4gefau1t/trojan-go](https://github.com/p4gefau1t/trojan-go) 与 [trojan-gfw/trojan](https://github.com/trojan-gfw/trojan) 协议规范构建，沿用 **GNU General Public License v3.0（GPL-3.0）** 开源协议。
