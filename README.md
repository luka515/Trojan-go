# Trojan-Go Optimized

基于原版 [p4gefau1t/trojan-go](https://github.com/p4gefau1t/trojan-go) 重构优化的精简高性能分支，升级至现代 Go 运行时（Go 1.26+）与最新依赖，主打**单文件零依赖部署、内网防探测、高并发低占用与可观测性**。

## 核心优化特性

* **现代运行时与性能调优**：升级 Go 1.26+ 工具链与核心加密/网络依赖，优化并发缓冲复用与连接回收，高并发后协程与内存干净释放。
* **双栈快速建连**：支持 IPv4 / IPv6 并行竞速建连（Happy Eyeballs），降低跨网与双栈环境下的首包卡顿。
* **内置静态伪装回落站**：无需额外安装 Nginx 或 Docker，自带静态伪装页面（返回标准 `200 OK` / `404` 及 `Server: nginx/1.24.0` 响应头），直接抵御主动探测。
* **内置私网屏蔽（防 SSRF）**：默认支持 `tcp.block_private`，自动拦截通过代理访问服务器回环地址、内网段及云主机元数据接口（如 `169.254.169.254`）的请求。
* **零断网热重载证书**：支持接收 `SIGHUP` 信号动态刷新 TLS 证书，续签证书无需重启服务或中断现有连接。
* **实时监控与健康检查**：内置本地 `/healthz` 与 Prometheus `/metrics` 接口，随时观测活跃连接数、协程数与内存占用。
* **全平台云端自动发版**：集成 GitHub Actions，一键构建 `linux-amd64`、`linux-arm64` 与 `darwin-arm64` 成品压缩包。

---

## 快速部署（Linux / systemd）

> 部署前请准备好指向当前服务器的域名及有效 TLS 证书（例如通过 `acme.sh` 申请的 `fullchain.pem` 与 `privkey.pem`），并在服务器防火墙放行对应端口。

### 1. 下载并安装二进制文件

以主流 `linux-amd64` 架构为例（ARM 机器请将文件名改为 `trojan-go-linux-arm64.tar.gz`）：

```bash
curl -fLO [https://github.com/luka515/Trojan-go/releases/latest/download/trojan-go-linux-amd64.tar.gz](https://github.com/luka515/Trojan-go/releases/latest/download/trojan-go-linux-amd64.tar.gz)
tar -xzf trojan-go-linux-amd64.tar.gz
install -m 755 trojan-go /usr/local/bin/trojan-go
rm -f trojan-go trojan-go-linux-amd64.tar.gz
/usr/local/bin/trojan-go -version
```

### 2. 生成强密码并写入服务端配置

将下方配置中的 `your-domain.com` 和证书路径替换为你的实际值：

```bash
mkdir -p /etc/trojan-go
NEW_PASS=$(openssl rand -base64 24 | tr -dc 'A-Za-z0-9' | head -c 24)
echo "你的节点密码（请妥善保存）：$NEW_PASS"

cat << EOF > /etc/trojan-go/config.json
{
  "run_type": "server",
  "local_addr": "0.0.0.0",
  "local_port": 443,
  "remote_addr": "127.0.0.1",
  "remote_port": 18080,
  "password": ["$NEW_PASS"],
  "log_level": 2,
  "tcp": {
    "block_private": true
  },
  "ssl": {
    "cert": "/path/to/fullchain.pem",
    "key": "/path/to/privkey.pem",
    "sni": "your-domain.com",
    "verify_hostname": true,
    "fallback_addr": "127.0.0.1",
    "fallback_port": 18080
  },
  "fallback_server": {
    "enabled": true,
    "listen_addr": "127.0.0.1:18080",
    "mode": "static"
  },
  "metrics": {
    "enabled": true,
    "addr": "127.0.0.1:19090"
  }
}
EOF
chmod 600 /etc/trojan-go/config.json
```

### 3. 配置 systemd 开机自启

```bash
cat << 'EOF' > /etc/systemd/system/trojan-go.service
[Unit]
Description=Trojan-Go Optimized Server
After=network-online.target nss-lookup.target
Wants=network-online.target

[Service]
Type=simple
User=root
ExecStart=/usr/local/bin/trojan-go -config /etc/trojan-go/config.json
ExecReload=/bin/kill -HUP $MAINPID
Restart=on-failure
RestartSec=5s
LimitNOFILE=1048576

[Install]
WantedBy=multi-user.target
EOF

systemctl daemon-reload
systemctl enable --now trojan-go
systemctl status trojan-go --no-pager
```

---

## 客户端配置示例（Clash / Mihomo）

```yaml
proxies:
  - name: TrojanGo-Optimized
    type: trojan
    server: your-domain.com
    port: 443
    password: "your-24-char-password"
    sni: your-domain.com
    udp: true
    skip-cert-verify: false
```

---

## 常用运维与监控命令

```bash
# 查看实时运行日志
journalctl -u trojan-go -f

# 证书续签后不断网热重载
systemctl reload trojan-go

# 健康检查（正常返回 ok）
curl -s [http://127.0.0.1:19090/healthz](http://127.0.0.1:19090/healthz)

# 查看活跃连接数、协程数与内存指标
curl -s [http://127.0.0.1:19090/metrics](http://127.0.0.1:19090/metrics) | grep trojan_go_
```

---

## 自行编译与发版

本地编译（需 Go 1.26+）：

```bash
CGO_ENABLED=0 go build -buildvcs=false -tags "full" -trimpath -ldflags="-s -w" -o trojan-go .
```

云端自动发版：进入仓库 **Actions → Build and Release → Run workflow**，输入版本号（如 `v1.0.1`）即可自动编译多平台压缩包并发布至 **Releases**。

## 致谢与许可

本项目基于 [p4gefau1t/trojan-go](https://github.com/p4gefau1t/trojan-go) 进行维护与优化，遵循原项目开源协议。仅用于学习交流与合法网络研究，请遵守当地法律法规。
