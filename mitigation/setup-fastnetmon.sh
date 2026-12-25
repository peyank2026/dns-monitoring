#!/usr/bin/env bash
# =============================================================================
# Setup FastNetMon (NetFlow/IPFIX port 2055) -> MikroTik Blackhole Integration
# Jalankan di server Linux (Debian/Ubuntu) sebagai root:
#   sudo ./setup-fastnetmon.sh \
#     --prefix "160.22.6.0/24" \
#     --mikrotik-host "160.22.6.42" \
#     --mikrotik-user "USER_ASLI" \
#     --mikrotik-pass "PASS_ASLI" \
#     --mikrotik-mode "route" \
#     --pps 5000 \
#     --mbps 100
# =============================================================================
set -euo pipefail

PREFIXES="160.22.6.0/24"
MIKROTIK_HOST=""
MIKROTIK_METHOD="rest"
MIKROTIK_USER=""
MIKROTIK_PASS=""
MIKROTIK_MODE="route"      # route | address-list
NETFLOW_PORT="2055"
THRESHOLD_PPS="5000"
THRESHOLD_MBPS="100"
BAN_TIME="300"
NOTIFY_SCRIPT="/opt/dns-monitoring/mitigation/fastnetmon-notify.sh"

while [[ $# -gt 0 ]]; do
  case "$1" in
    --prefix) PREFIXES="$2"; shift 2 ;;
    --mikrotik-host) MIKROTIK_HOST="$2"; shift 2 ;;
    --mikrotik-method) MIKROTIK_METHOD="$2"; shift 2 ;;
    --mikrotik-user) MIKROTIK_USER="$2"; shift 2 ;;
    --mikrotik-pass) MIKROTIK_PASS="$2"; shift 2 ;;
    --mikrotik-mode) MIKROTIK_MODE="$2"; shift 2 ;;
    --netflow-port) NETFLOW_PORT="$2"; shift 2 ;;
    --pps) THRESHOLD_PPS="$2"; shift 2 ;;
    --mbps) THRESHOLD_MBPS="$2"; shift 2 ;;
    --ban-time) BAN_TIME="$2"; shift 2 ;;
    *) echo "Unknown arg: $1" >&2; exit 1 ;;
  esac
done

if [[ $EUID -ne 0 ]]; then
  echo "Harap jalankan sebagai root (sudo)." >&2
  exit 1
fi

if [[ -z "$MIKROTIK_HOST" || -z "$MIKROTIK_USER" || -z "$MIKROTIK_PASS" ]]; then
  echo "Wajib isi: --mikrotik-host, --mikrotik-user, dan --mikrotik-pass" >&2
  exit 1
fi

if ! command -v fastnetmon >/dev/null 2>&1; then
  echo "[1/5] Menginstall fastnetmon..."
  apt-get update -qq && apt-get install -y fastnetmon
else
  echo "[1/5] fastnetmon sudah terinstall."
fi

echo "[2/5] Menulis /etc/networks_list..."
: > /etc/networks_list
IFS=',' read -ra NET_ARR <<< "$PREFIXES"
for pfx in "${NET_ARR[@]}"; do
  pfx_trim=$(echo "$pfx" | xargs)
  [[ -n "$pfx_trim" ]] && echo "$pfx_trim" >> /etc/networks_list
done

echo "[3/5] Mengonfigurasi /etc/fastnetmon.conf (NetFlow/IPFIX port ${NETFLOW_PORT})..."
CONF="/etc/fastnetmon.conf"
[[ -f "$CONF" ]] && cp "$CONF" "${CONF}.bak.$(date +%s)"

set_conf() {
  local key="$1" val="$2"
  if grep -qE "^[#[:space:]]*${key}[[:space:]]*=" "$CONF" 2>/dev/null; then
    sed -i "s|^[#[:space:]]*${key}[[:space:]]*=.*|${key} = ${val}|" "$CONF"
  else
    echo "${key} = ${val}" >> "$CONF"
  fi
}

touch "$CONF"
set_conf "logging_level" "info"
set_conf "mirror" "off"
set_conf "sflow" "off"
set_conf "netflow" "on"
set_conf "netflow_port" "$NETFLOW_PORT"
set_conf "netflow_host" "0.0.0.0"
set_conf "average_calculation_time" "5"
set_conf "ban_for_pps" "on"
set_conf "threshold_pps" "$THRESHOLD_PPS"
set_conf "ban_for_bandwidth" "on"
set_conf "threshold_mbps" "$THRESHOLD_MBPS"
set_conf "ban_time" "$BAN_TIME"
set_conf "unban_enabled" "on"
set_conf "notify_script_path" "$NOTIFY_SCRIPT"
set_conf "networks_list_path" "/etc/networks_list"

echo "[4/5] Menyimpan kredensial MikroTik di /etc/default/fastnetmon-mitigation..."
cat > /etc/default/fastnetmon-mitigation <<EOF
MIKROTIK_HOST="${MIKROTIK_HOST}"
MIKROTIK_METHOD="${MIKROTIK_METHOD}"
MIKROTIK_USER="${MIKROTIK_USER}"
MIKROTIK_PASS="${MIKROTIK_PASS}"
MIKROTIK_MODE="${MIKROTIK_MODE}"
MIKROTIK_LIST="ddos_blackhole"
FASTNETMON_BAN_TIMEOUT="5m"
EOF
chmod 600 /etc/default/fastnetmon-mitigation
chmod +x "$NOTIFY_SCRIPT"

echo "[5/5] Memasang systemd drop-in & restart fastnetmon..."
mkdir -p /etc/systemd/system/fastnetmon.service.d
cat > /etc/systemd/system/fastnetmon.service.d/mitigation.conf <<EOF
[Service]
EnvironmentFile=/etc/default/fastnetmon-mitigation
EOF

systemctl daemon-reload
systemctl enable --now fastnetmon
systemctl restart fastnetmon

echo ""
echo "Selesai! Cek status listener UDP ${NETFLOW_PORT} & status FastNetMon:"
echo "  ss -ulnp | grep ${NETFLOW_PORT}"
echo "  systemctl status fastnetmon --no-pager"
echo "  fastnetmon_client"
