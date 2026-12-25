# Trojan-Go 优化与加固说明 (v0.11.0-opt)

本版本基于原版 `p4gefau1t/trojan-go`（`master` 分支）进行全面安全加固、性能调优与工具链现代化改造，默认配置下与原版 Trojan / Trojan-Go / Shadowrocket / Clash 等客户端 **100% 向下兼容**。

---

## 一、安全漏洞修复与抗攻击加固

1. **修复远程 DoS Panic 漏洞 (`tunnel/metadata.go`)**
   - 修复域名长度 `uint8` 溢出（当域名长度为 254/255 字节时 `length+2` 溢出为 0/1 导致切片越界崩溃）。
   - 修复非法端口解析时 `common.Must(err)` 导致进程直接退出的问题。
2. **修复 Trojan 鉴权分包缺陷与 IP 额度泄漏 (`tunnel/trojan/server.go`)**
   - 将读取 56 字节密码哈希的 `Read` 改为 `io.ReadFull`，避免 TCP 分包误拒合法客户端。
   - 严格校验协议头两处 `
` 分隔符，并增加默认 15 秒鉴权超时（`auth_timeout`），防止慢速连接攻击。
   - 若 `AddIP` 成功后头部后续解析失败，自动回滚 `DelIP`，防止在线 IP 计数泄漏。
3. **修复 TLS 服务端加密私钥逻辑反转与 100% CPU 死循环 (`tunnel/tls/server.go`, `tunnel/tls/fingerprint/tls.go`)**
   - 修复 `loadKeyPair` 中带密码私钥解密判断写反（`err == nil`）及证书读取错误未检查的问题。
   - 修复 `checkKeyPairLoop` 在文件读取失败时直接 `continue` 跳过定时器导致的 CPU 100% 空转。
   - 强制服务端与标准客户端最低 TLS 版本为 **TLS 1.2**，并增加 TLS 握手超时（`handshake_timeout`，默认 15 秒）。
   - 修复 `ParseCipher` 密码套件校验死代码问题。
4. **修复 SOCKS5 / Freedom UDP 畸形包越界 Panic (`tunnel/socks/server.go`, `tunnel/freedom/conn.go`)**
   - 增加 `n < 4` 报文长度校验，防止畸形短 UDP 包触发 `buf[3:n]` 越界崩溃。
   - 修复 SOCKS5 UDP 会话超时硬编码为 5 秒的问题，改为正确读取配置中的 `udp_timeout`（默认 60 秒）。

---

## 二、高并发性能、内存池化与泄漏治理

1. **分级内存缓冲池 (`common/pool.go`, `proxy/proxy.go`, `redirector/redirector.go`, `tunnel/trojan/`)**
   - 新增 32KiB（TCP 转发）与 8KiB（UDP 转发与协议头组装）`sync.Pool`。
   - 消除 `proxy.relayPacketLoop` 中每个 UDP 数据包分配一次 8KB 内存的严重 GC 热点。
   - TCP 转发与回落统一使用 `common.CopyBuffer`，在复用缓冲的同时保留 Go 原生 `splice` 零拷贝快路径。
2. **全面升级为类型安全原子操作并修复限速死锁 (`statistic/memory/memory.go`, `tunnel/trojan/`)**
   - 使用 Go 1.19+ 标准库 `atomic.Uint64` / `atomic.Int32` 替代原始 `sync/atomic` 指针操作，彻底消除 32 位设备（ARM/MIPS 路由器）内存对齐崩溃风险。
   - 修复 `AddTraffic` 在持有读锁期间等待限速器导致 `SetSpeedLimit` 死锁的问题，并修复上下行限速使用 `else if` 互斥的缺陷。
   - 修复 `speedUpdater` 定时器未释放及并发重置流量导致的无符号数下溢。
3. **全面修复连接、协程与数据库连接泄漏**
   - `statistic/mysql/mysql.go`：补齐 `rows.Close()`、配置数据库连接池参数、修复 `RowsAffected` 判断条件写反的问题。
   - `tunnel/tls/client.go`、`tunnel/websocket/client.go`、`tunnel/mux/server.go`、`tunnel/mux/client.go`：统一补齐握手/初始化失败时的底层连接关闭与资源清理。
   - `tunnel/websocket/server.go`：改用带缓冲 channel 与 `time.NewTimer`，修复握手超时后的 goroutine 永久阻塞泄漏。
   - `tunnel/adapter/server.go`：将本地入站协议嗅探移入独立 goroutine 并加超时，防止单个慢连接卡死整个本地代理监听循环。
   - `tunnel/freedom/client.go`：为出站 TCP 拨号补齐 15 秒连接超时与 KeepAlive。
   - `tunnel/trojan/client.go`：补齐首包负载的流量统计，用可取消的 `time.AfterFunc` 替代无条件休眠 100ms 的 goroutine。

---

## 三、TLS 隐蔽性增强、回落升级与运维能力

1. **现代浏览器 uTLS 指纹扩展 (`tunnel/tls/client.go`)**
   - 升级 `refraction-networking/utls` 至 `v1.6.7`，`ssl.fingerprint` 新增支持：
     `chrome`、`firefox`、`ios`、`safari`、`edge`、`android`、`360`、`qq`、`randomized`、`randomizedalpn`、`randomizednoalpn`。
2. **TLS 证书 `SIGHUP` 无感热重载 (`tunnel/tls/reload_unix.go`)**
   - 在 Linux / macOS 上支持通过 `kill -HUP <pid>` 立即无中断重载 TLS 证书与私钥，方便对接 `acme.sh` / `certbot` 续签钩子。
3. **回落支持 PROXY Protocol v1 (`redirector/redirector.go`, `tunnel/tls/`, `tunnel/trojan/`)**
   - 新增可选配置 `fallback_proxy_protocol`（默认 `false`），开启后向后端 Nginx / Caddy 透传真实来访 IP。
4. **可选握手随机填充 (`tunnel/trojan/`)**
   - 新增可选开关 `padding`（默认 `false`，保持与所有原版客户端完全兼容）。客户端与服务端同时设为 `true` 时，在 Trojan 握手头后附加 16–271 字节随机长度填充以弱化握手包长特征。
5. **内置轻量级指标与健康检查 (`proxy/metrics.go`, `proxy/config.go`)**
   - 新增可选配置段 `metrics`（默认关闭，仅监听 `127.0.0.1:9090`），提供 `/metrics`（Prometheus 格式）、`/healthz` 及可选 `/debug/pprof/`。
6. **工具链与构建现代化 (`go.mod`, `Dockerfile`, `Makefile`)**
   - 升级至 Go 1.22，全面清除已废弃的 `io/ioutil` 与 `grpc.WithInsecure()`。
   - 更新 `Dockerfile` 直接从本地源码构建，更新 `Makefile` 增加 `make tidy`、`make test-race` 及 `linux-arm64` / `darwin-arm64` 目标。

---

---

## 四、全服务器通用化升级（v0.11.1-opt，100% 保持第三方客户端兼容）

### A. 纯正向默认生效优化
1. **内置私网 / 保留 CIDR 屏蔽 (`common/private_ip.go`, `tunnel/router/client.go`, `tunnel/freedom/`)**
   - 使用 Go `net/netip` 内置完整 IPv4/IPv6 私网、回环、链路本地、CGNAT、组播与保留网段列表（含 `::ffff:` 映射地址还原）。
   - `router` 中的 `geoip:private` 规则现已原生从内置列表加载，**彻底摆脱对外部 `geoip.dat` 文件的强依赖**。
   - `freedom` 出站新增 `tcp.block_private`（默认 `false` 兼容本地测试，生产服务端推荐设为 `true`），在 DNS 解析后对 TCP/UDP 出站统一拦截私网地址，防止 SSRF 与 DNS Rebinding 攻击。
2. **出站双栈竞速（RFC 8305 Happy Eyeballs）+ 带 TTL 缓存的备用 DNS (`tunnel/freedom/dns.go`, `tunnel/freedom/client.go`, `tunnel/freedom/conn.go`)**
   - 自动适应纯 IPv4、纯 IPv6、双栈或 IPv6 半通的各类国外 VPS：默认交错并发探测 IPv6/IPv4（错峰 250ms，若某协议栈立即返回不可达则无需等待直接切换），胜出后立即取消并关闭其余尝试连接，无连接泄漏。
   - 内置 60 秒 TTL 内存 DNS 缓存（上限 4096 条防内存膨胀），当服务器系统 `/etc/resolv.conf` 失效或超时时自动回退到备用 DNS（默认 `1.1.1.1:53` / `8.8.8.8:53`，可通过 `tcp.dns_servers` 自定义），TCP 与 UDP 出站均受益。

### B. 按需开启的可选项（默认关闭，不影响原有 Nginx / 手动证书部署）
3. **可选内置轻量级伪装回落站 (`redirector/decoy.go`, `proxy/server/server.go`)**
   - 新增配置段 `fallback_server`（默认 `enabled: false`）。在未安装 Nginx/Caddy 的裸机 VPS 上开启后，可本地监听（如 `127.0.0.1:8080`）承接回落流量，支持：
     - `mode: "static"`：托管自定义静态目录（`static_dir`）或内置标准静态页，对未知路径正常返回 `404`，并可自定义 `server_header`。
     - `mode: "reverse_proxy"`：填写 `reverse_proxy`（如 `https://example.com`）将探测请求反向代理至真实网站。
4. **可选内置 ACME 自动签发与续签证书 (`tunnel/tls/acme.go`, `tunnel/tls/server.go`, `tunnel/tls/config.go`)**
   - 新增配置段 `ssl.acme`（默认 `enabled: false`）。开启后无需提前准备 `cert` / `key` 文件，只要域名解析到服务器 443 端口即可直接通过 **TLS-ALPN-01** 自动向 Let's Encrypt 申请并续签证书（无需额外开放 80 端口；若需 HTTP-01 可选填 `http_addr: ":80"`）。
   - 收到 `acme-tls/1` 校验连接时自动完成握手并干净断开，不干扰正常代理与回落逻辑。

---

## 五、本地编译与验证步骤

请确保本机已安装 **Go 1.22 或更高版本**（在终端运行 `go version` 确认），解压源码后在项目根目录执行：

```bash
# 1. 拉取更新后的依赖并生成新的 go.sum
go mod tidy

# 2. 编译完整版本（当前系统架构）
make
# 或直接使用 go build：
go build -tags "full" -trimpath -ldflags="-s -w" -o trojan-go .

# 3. 交叉编译示例（Linux amd64 / arm64）
CGO_ENABLED=0 GOOS=linux GOARCH=amd64 go build -tags "full" -trimpath -ldflags="-s -w" -o trojan-go-linux-amd64 .
CGO_ENABLED=0 GOOS=linux GOARCH=arm64 go build -tags "full" -trimpath -ldflags="-s -w" -o trojan-go-linux-arm64 .

# 4. 运行单元测试与竞态检测（可选）
go test -race ./common ./config ./statistic/memory ./tunnel/freedom ./tunnel/trojan ./tunnel/tls ./redirector ./url
```

---

## 六、抗主动探测深化、早期下行切分与 Go 1.27 升级（v1.1.0）

1. **严格 SNI 证书守卫与现代 TLS 默认参数 (`tunnel/tls/`)**
   - 修复空 `CommonName` 证书在收到无 SNI 的 IP 直连扫段时触发空字符串相等而漏出真实证书的问题，增加域名大小写与末尾点号归一化比对。
   - 默认开启 TLS 会话票据（`ssl.reuse_session: true`）与双栈 `ALPN: ["h2", "http/1.1"]`（启用 WebSocket 时自动收敛为 `http/1.1`），升级工具链至 **Go 1.27.5**。
2. **流式首包十六进制快筛与恒定时间鉴权 (`tunnel/trojan/server.go`, `statistic/memory/memory.go`)**
   - 消除纯 Trojan 模式在 TLS 层与鉴权层的双重阻塞等待，逐字节校验前 56 位小写十六进制与 `CRLF`，非合法首包立即毫秒级退回并转交回落站；内存密码哈希升级为 `subtle.ConstantTimeCompare`。
3. **内置伪装站 HTTP/1.1 + HTTP/2 (h2c) 双栈与 Nginx 错误页拟态 (`redirector/decoy.go`)**
   - 基于 Go 标准库 `http.Protocols` 原生支持明文 HTTP/2（`h2c`）回落，消除 `ALPN: h2` 协商与回落解析不一致的问题。
   - 使用 Nginx 标准 HTML `403 / 404 / 405 / 502` 响应体替换 Go `net/http` 默认 19 字节纯文本 `404` 指纹，并补齐读写与请求头大小限制。
4. **前 16KiB 下行 TLS 记录随机切分与连接半关闭 (`common/pool.go`, `proxy/proxy.go`, `tunnel/transport/`)**
   - 服务端下行前 16KiB 窗口内对大于 1KiB 的突发握手数据按 `256–960` 字节随机切分写入，超出阈值后恢复 32KiB 缓冲池直通；支持透明流 `CloseWrite()` 半关闭与入站 `TCP_NODELAY` / `KeepAlive` 调优。
5. **分享链接快速输出与 CI 清理 (`proxy/option.go`, `.github/workflows/`)**
   - 新增 `-print-link`（可选 `-public-host`）一键从配置文件输出通用 `trojan://` 链接与 Mihomo 配置片段；清理旧版冲突 Actions，并在发版构建中注入版本号与 Git Commit。
