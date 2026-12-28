#!/usr/bin/env bash
set -euo pipefail

REPO="luka515/Trojan-go"
BIN_PATH="/usr/bin/trojan-go"
CONFIG_DIR="/etc/trojan-go"
CONFIG_PATH="${CONFIG_DIR}/config.json"
CERT_CACHE_DIR="/var/lib/trojan-go/certs"
SERVICE_PATH="/etc/systemd/system/trojan-go.service"

VERSION="${VERSION:-latest}"
DOMAIN="${DOMAIN:-}"
EMAIL="${EMAIL:-}"
PASSWORD="${PASSWORD:-}"
PORT="${PORT:-443}"
FALLBACK_PORT="${FALLBACK_PORT:-8080}"
CERT_PATH="${CERT_PATH:-}"
KEY_PATH="${KEY_PATH:-}"
FORCE_OVERWRITE="${FORCE_OVERWRITE:-0}"
YES="${YES:-0}"

RED='\033[0;31m'
GREEN='\033[0;32m'
YELLOW='\033[1;33m'
CYAN='\033[0;36m'
NC='\033[0m'

info()  { echo -e "${CYAN}[INFO]${NC}$*"; }
ok()    { echo -e "${GREEN}[OK]${NC}$*"; }
warn()  { echo -e "${YELLOW}[WARN]${NC}$*"; }
error() { echo -e "${RED}[ERROR]${NC}$*" >&2; exit 1; }

require_root() {
  if [ "${EUID}" -ne 0 ]; then
    error "请使用 root 权限运行此脚本（例如在命令前加 sudo）"
  fi
}

detect_arch() {
  local os arch
  os="$(uname -s)"
  [ "${os}" = "Linux" ] || error "此一键脚本仅支持 Linux 服务端（当前系统: ${os}）"
  arch="$(uname -m)"
  case "${arch}" in
    x86_64|amd64)  ARCH="amd64" ;;
    aarch64|arm64) ARCH="arm64" ;;
    *) error "暂不支持该 CPU 架构: ${arch}（目前预编译包支持 amd64 / arm64）" ;;
  esac
}

check_deps() {
  for cmd in curl tar; do
    command -v "${cmd}" >/dev/null 2>&1 || error "缺少基础命令 ${cmd}，请先安装后重试"
  done
}

read_tty() {
  local prompt="$1"
  local var_name="$2"
  local val=""
  if [ -r /dev/tty ]; then
    read -r -p "${prompt}" val </dev/tty || true
  else
    read -r -p "${prompt}" val || true
  fi
  printf -v "${var_name}" '%s' "${val}"
}

gen_password() {
  if command -v openssl >/dev/null 2>&1; then
    openssl rand -base64 32 | tr -dc 'A-Za-z0-9' | cut -c1-24
  else
    dd if=/dev/urandom bs=48 count=1 2>/dev/null | base64 | tr -dc 'A-Za-z0-9' | cut -c1-24
  fi
}

validate_safe_value() {
  local name="$1"
  local val="$2"
  if [[ "${val}" == *\"* || "${val}" == *\\* || "${val}" == *$'\n'* || "${val}" == *$'\r'* ]]; then
    error "${name} 包含非法字符（不允许双引号、反斜杠或换行符）"
  fi
}

download_and_install_binary() {
  local tmp_dir base_url tarball checksum_file
  tmp_dir="$(mktemp -d)"
  trap 'rm -rf "${tmp_dir}"' RETURN

  tarball="trojan-go-linux-${ARCH}.tar.gz"
  checksum_file="checksums.txt"

  if [ "${VERSION}" = "latest" ]; then
    base_url="https://github.com/${REPO}/releases/latest/download"
  else
    base_url="https://github.com/${REPO}/releases/download/${VERSION}"
  fi

  info "正在下载 Trojan-Go (${VERSION} / linux-${ARCH})..."
  curl -fL --progress-bar "${base_url}/${tarball}" -o "${tmp_dir}/${tarball}" || error "下载失败，请检查网络或版本号 ${VERSION}"
  curl -fsSL "${base_url}/${checksum_file}" -o "${tmp_dir}/${checksum_file}" || error "下载 checksums.txt 失败"

  if command -v sha256sum >/dev/null 2>&1; then
    info "正在校验 SHA-256..."
    (cd "${tmp_dir}" && grep "${tarball}" "${checksum_file}" | sha256sum -c -) || error "SHA-256 校验未通过，已中止安装"
  else
    warn "系统未安装 sha256sum，跳过完整性校验"
  fi

  tar -xzf "${tmp_dir}/${tarball}" -C "${tmp_dir}"
  [ -f "${tmp_dir}/trojan-go" ] || error "压缩包中未找到 trojan-go 二进制文件"

  if [ -f "${BIN_PATH}" ]; then
    cp -a "${BIN_PATH}" "${BIN_PATH}.bak"
  fi
  install -m 0755 "${tmp_dir}/trojan-go" "${BIN_PATH}"
  ok "二进制已安装至 ${BIN_PATH}"
  "${BIN_PATH}" -version | sed -n '1,3p'
}

write_systemd_service() {
  cat << 'UNIT' > "${SERVICE_PATH}"
[Unit]
Description=Trojan-Go Hardened Server
Documentation=https://github.com/luka515/Trojan-go
After=network.target nss-lookup.target

[Service]
Type=simple
User=root
ExecStart=/usr/bin/trojan-go -config /etc/trojan-go/config.json
ExecReload=/bin/kill -HUP $MAINPID
Restart=on-failure
RestartSec=5s
LimitNOFILE=51200

[Install]
WantedBy=multi-user.target
UNIT
  systemctl daemon-reload
  systemctl enable trojan-go >/dev/null 2>&1 || true
}

open_firewall_port() {
  local p="$1"
  if command -v ufw >/dev/null 2>&1 && ufw status 2>/dev/null | grep -qi "Status: active"; then
    ufw allow "${p}/tcp" >/dev/null 2>&1 || true
    info "已在 ufw 防火墙放行 ${p}/tcp"
  elif command -v firewall-cmd >/dev/null 2>&1 && firewall-cmd --state >/dev/null 2>&1; then
    firewall-cmd --permanent --add-port="${p}/tcp" >/dev/null 2>&1 || true
    firewall-cmd --reload >/dev/null 2>&1 || true
    info "已在 firewalld 防火墙放行 ${p}/tcp"
  fi
}

check_port_conflict() {
  local p="$1"
  if command -v ss >/dev/null 2>&1; then
    if ss -lntH "sport = :${p}" 2>/dev/null | grep -q .; then
      warn "检测到端口 ${p} 当前已被其他进程占用，若非旧版 trojan-go 请先释放该端口，否则启动会失败。"
    fi
  fi
}

write_config() {
  mkdir -p "${CONFIG_DIR}" "${CERT_CACHE_DIR}"
  chmod 700 "${CERT_CACHE_DIR}"

  local acme_enabled="true"
  if [ -n "${CERT_PATH}" ] && [ -n "${KEY_PATH}" ]; then
    acme_enabled="false"
  fi

  cat << JSON > "${CONFIG_PATH}"
{
  "run_type": "server",
  "local_addr": "0.0.0.0",
  "local_port": ${PORT},
  "remote_addr": "127.0.0.1",
  "remote_port": ${FALLBACK_PORT},
  "password": [
    "${PASSWORD}"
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
    "listen_addr": "127.0.0.1:${FALLBACK_PORT}",
    "mode": "static",
    "static_dir": "",
    "server_header": "nginx/1.24.0"
  },
  "ssl": {
    "cert": "${CERT_PATH}",
    "key": "${KEY_PATH}",
    "sni": "${DOMAIN}",
    "alpn": [
      "h2",
      "http/1.1"
    ],
    "reuse_session": true,
    "handshake_timeout": 15,
    "fallback_port": ${FALLBACK_PORT},
    "acme": {
      "enabled": ${acme_enabled},
      "domains": [
        "${DOMAIN}"
      ],
      "email": "${EMAIL}",
      "cache_dir": "${CERT_CACHE_DIR}",
      "http_addr": ""
    }
  },
  "metrics": {
    "enabled": false,
    "addr": "127.0.0.1:9090"
  }
}
JSON
  chmod 600 "${CONFIG_PATH}"
  ok "配置文件已生成: ${CONFIG_PATH}"
}

print_link_info() {
  [ -x "${BIN_PATH}" ] || error "未找到 ${BIN_PATH}，请先安装"
  [ -f "${CONFIG_PATH}" ] || error "未找到配置文件 ${CONFIG_PATH}"
  echo ""
  "${BIN_PATH}" -config "${CONFIG_PATH}" -print-link
}

tune_kernel() {
  if [ "${SKIP_SYSCTL:-0}" = "1" ]; then
    info "已设置 SKIP_SYSCTL=1，跳过内核网络参数调优"
    return 0
  fi

  if [ ! -w /proc/sys/net/ipv4/tcp_congestion_control ] || [ ! -d /etc/sysctl.d ]; then
    warn "当前环境无内核参数写入权限（可能是容器虚拟化），跳过网络调优"
    return 0
  fi

  local mem_kb=0
  if [ -r /proc/meminfo ]; then
    mem_kb="$(awk '/^MemTotal:/ {print $2; exit}' /proc/meminfo 2>/dev/null || echo 0)"
  fi
  local max_buf=16777216
  if [ "${mem_kb:-0}" -gt 0 ] && [ "${mem_kb}" -le 1048576 ]; then
    max_buf=8388608
  fi

  modprobe tcp_bbr 2>/dev/null || true
  local avail_cc=""
  avail_cc="$(sysctl -n net.ipv4.tcp_available_congestion_control 2>/dev/null || true)"
  local use_bbr=0
  if [[ " ${avail_cc} " == *" bbr "* ]]; then
    use_bbr=1
  else
    warn "当前内核不支持 BBR（可用算法: ${avail_cc:-未知}），仅应用通用 TCP 低延迟参数"
  fi

  local sysctl_file="/etc/sysctl.d/99-trojan-go.conf"
  {
    echo "# Managed by Trojan-Go install.sh (v1.2+ proxy tuning)"
    if [ "${use_bbr}" -eq 1 ]; then
      echo "net.core.default_qdisc = fq"
      echo "net.ipv4.tcp_congestion_control = bbr"
    fi
    echo "net.ipv4.tcp_slow_start_after_idle = 0"
    echo "net.ipv4.tcp_notsent_lowat = 16384"
    echo "net.ipv4.tcp_mtu_probing = 1"
    echo "net.ipv4.tcp_fastopen = 3"
    echo "net.core.rmem_max = ${max_buf}"
    echo "net.core.wmem_max = ${max_buf}"
    echo "net.ipv4.tcp_rmem = 4096 87380 ${max_buf}"
    echo "net.ipv4.tcp_wmem = 4096 65536 ${max_buf}"
  } > "${sysctl_file}"

  if sysctl -p "${sysctl_file}" >/dev/null 2>&1; then
    if [ "${use_bbr}" -eq 1 ]; then
      ok "内核网络调优已生效（BBR + fq + TFO=3 + 缓冲上限 $((max_buf / 1048576))MB）"
    else
      ok "通用 TCP 低延迟参数已生效（TFO=3 + 缓冲上限 $((max_buf / 1048576))MB）"
    fi
  else
    warn "部分内核参数加载失败，已保留可用优化（可运行 sysctl -p ${sysctl_file} 查看详情）"
  fi
}

do_install() {
  require_root
  detect_arch
  check_deps

  local need_config=1
  if [ -f "${CONFIG_PATH}" ] && [ "${FORCE_OVERWRITE}" != "1" ]; then
    warn "检测到已有配置文件 ${CONFIG_PATH}"
    if [ -z "${DOMAIN}" ] && [ -r /dev/tty ]; then
      local ans=""
      read_tty "是否保留现有配置仅升级二进制？[Y/n]: " ans
      if [[ ! "${ans}" =~ ^[Nn]$ ]]; then
        need_config=0
      fi
    else
      info "非交互模式下默认保留现有配置仅升级二进制（如需覆盖请设置 FORCE_OVERWRITE=1）"
      need_config=0
    fi
  fi

  if [ "${need_config}" -eq 1 ]; then
    if [ -z "${DOMAIN}" ]; then
      read_tty "请输入已解析到本机 IP 的域名（必填，例如 node.example.com）: " DOMAIN
    fi
    DOMAIN="$(echo "${DOMAIN}" | tr -d '[:space:]')"
    [ -n "${DOMAIN}" ] || error "域名不能为空"
    validate_safe_value "DOMAIN" "${DOMAIN}"

    if [ -z "${EMAIL}" ]; then
      if [ -z "${PASSWORD}" ] && [ -r /dev/tty ]; then
        read_tty "请输入 ACME 证书通知邮箱（回车默认 admin@${DOMAIN}）: " EMAIL
      fi
      EMAIL="${EMAIL:-admin@${DOMAIN}}"
    fi
    validate_safe_value "EMAIL" "${EMAIL}"

    if [ -z "${PASSWORD}" ]; then
      if [ -r /dev/tty ]; then
        read_tty "请输入连接密码（直接回车自动生成 24 位强随机密码）: " PASSWORD
      fi
      if [ -z "${PASSWORD}" ]; then
        PASSWORD="$(gen_password)"
        info "已自动生成高强度随机密码"
      fi
    fi
    validate_safe_value "PASSWORD" "${PASSWORD}"

    [[ "${PORT}" =~ ^[0-9]+$ ]] && [ "${PORT}" -ge 1 ] && [ "${PORT}" -le 65535 ] || error "无效监听端口: ${PORT}"
    if [ -z "${CERT_PATH}" ] && [ "${PORT}" -ne 443 ]; then
      warn "内置 ACME (TLS-ALPN-01) 自动申请证书要求外网通过 443 端口访问，非 443 端口请自行提供 CERT_PATH 和 KEY_PATH"
    fi

    check_port_conflict "${PORT}"
  fi

  download_and_install_binary

  if [ "${need_config}" -eq 1 ]; then
    write_config
    open_firewall_port "${PORT}"
  fi

  tune_kernel

  if command -v systemctl >/dev/null 2>&1; then
    write_systemd_service
    systemctl restart trojan-go
    sleep 1
    if systemctl is-active --quiet trojan-go; then
      ok "Trojan-Go 服务已启动并设为开机自启"
    else
      warn "服务启动异常，请执行 journalctl -u trojan-go -n 30 --no-pager 查看日志"
    fi
  else
    warn "当前环境未检测到 systemd，请手动运行: ${BIN_PATH} -config ${CONFIG_PATH}"
  fi

  print_link_info

  if [ "${need_config}" -eq 1 ] && [ -z "${CERT_PATH}" ]; then
    echo ""
    info "提示：已启用内置 ACME（TLS-ALPN-01）自动签发证书与 h2c 双栈内置伪装站。"
    info "请确保域名 ${DOMAIN} 的 DNS A/AAAA 记录已直接指向本机 IP（不要开启 Cloudflare 橙色云代理），"
    info "首次通过 HTTPS 或客户端连接 ${DOMAIN}:${PORT} 时将自动完成证书签发与持久化缓存。"
  fi
}

do_upgrade() {
  require_root
  detect_arch
  check_deps
  download_and_install_binary
  tune_kernel
  if command -v systemctl >/dev/null 2>&1 && [ -f "${SERVICE_PATH}" ]; then
    systemctl restart trojan-go
    sleep 1
    if systemctl is-active --quiet trojan-go; then
      ok "无损升级完成，Trojan-Go 已使用新版本运行"
    else
      warn "重启异常，请执行 journalctl -u trojan-go -n 30 --no-pager 检查日志"
    fi
  fi
}

do_uninstall() {
  require_root
  if [ "${YES}" != "1" ] && [ -r /dev/tty ]; then
    local ans=""
    read_tty "确定要卸载 Trojan-Go 并删除配置与证书缓存吗？[y/N]: " ans
    [[ "${ans}" =~ ^[Yy]$ ]] || { info "已取消卸载"; exit 0; }
  fi
  if command -v systemctl >/dev/null 2>&1; then
    systemctl stop trojan-go 2>/dev/null || true
    systemctl disable trojan-go 2>/dev/null || true
    rm -f "${SERVICE_PATH}"
    systemctl daemon-reload 2>/dev/null || true
  fi
  rm -f "${BIN_PATH}" "${BIN_PATH}.bak"
  rm -rf "${CONFIG_DIR}" "/var/lib/trojan-go"
  rm -f "/etc/sysctl.d/99-trojan-go.conf"
  ok "Trojan-Go 已彻底卸载"
}

usage() {
  cat << USAGE
Trojan-Go 零依赖一键管理脚本 (https://github.com/${REPO})

用法:
  install.sh [install]     交互式安装（已有配置时默认保留并升级二进制）
  install.sh upgrade       无损升级二进制到最新 Release 并重启服务
  install.sh link          重新打印通用 trojan:// 链接与 Mihomo 配置片段
  install.sh uninstall     停止服务并彻底卸载

无交互环境变量示例:
  DOMAIN=node.example.com EMAIL=admin@example.com bash <(curl -fsSL https://raw.githubusercontent.com/${REPO}/master/install.sh)
USAGE
}

case "${1:-install}" in
  install)   do_install ;;
  upgrade)   do_upgrade ;;
  link)      print_link_info ;;
  uninstall) do_uninstall ;;
  -h|--help|help) usage ;;
  *) error "未知参数: $1（使用 --help 查看用法）" ;;
esac
