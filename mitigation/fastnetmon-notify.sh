#!/usr/bin/env bash
# =============================================================================
# FastNetMon notify_about_attack.sh Integration Hook
# Dipanggil otomatis oleh FastNetMon saat threshold PPS/BPS terlewati.
# Argumen standar FastNetMon:
#   $1 = IP target/attacker
#   $2 = direction (incoming / outgoing)
#   $3 = pps
#   $4 = action (ban / unban / attack_details)
#
# Install di /usr/local/bin/notify_about_attack.sh (chmod +x)
# dan set di /etc/fastnetmon.conf:
#   notify_script_path = /usr/local/bin/notify_about_attack.sh
# =============================================================================
set -euo pipefail

IP="${1:-}"
DIRECTION="${2:-incoming}"
PPS="${3:-0}"
ACTION="${4:-ban}"

WEBHOOK_URL="${DDOS_WEBHOOK_URL:-}"
BAN_TIMEOUT="${FASTNETMON_BAN_TIMEOUT:-5m}"
LOG_FILE="/var/log/fastnetmon-mitigation.log"

# Optional MikroTik Blackhole integration (RouterOS v7 REST API or SSH)
# Contoh env:
#   MIKROTIK_HOST="192.168.88.1"
#   MIKROTIK_METHOD="rest"          # rest | ssh
#   MIKROTIK_USER="ddos-bot"
#   MIKROTIK_PASS="password-kuat"   # untuk mode rest
#   MIKROTIK_SSH_KEY="/root/.ssh/id_ed25519_mikrotik" # untuk mode ssh
#   MIKROTIK_MODE="address-list"    # address-list | route
MIKROTIK_HOST="${MIKROTIK_HOST:-}"
MIKROTIK_METHOD="${MIKROTIK_METHOD:-rest}"
MIKROTIK_USER="${MIKROTIK_USER:-ddos-bot}"
MIKROTIK_PASS="${MIKROTIK_PASS:-}"
MIKROTIK_SSH_KEY="${MIKROTIK_SSH_KEY:-}"
MIKROTIK_MODE="${MIKROTIK_MODE:-address-list}"
MIKROTIK_LIST="${MIKROTIK_LIST:-ddos_blackhole}"
MIKROTIK_PORT="${MIKROTIK_PORT:-}"
MIKROTIK_ROS_VER="${MIKROTIK_ROS_VER:-7}"
SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"

if [[ -z "$IP" ]]; then
  echo "Usage: $0 <ip> <direction> <pps> <ban|unban>" >&2
  exit 1
fi

log_msg() {
  echo "$(date '+%Y-%m-%d %H:%M:%S') [$ACTION] ip=$IP dir=$DIRECTION pps=$PPS $1" | tee -a "$LOG_FILE" 2>/dev/null || true
}

send_webhook() {
  [[ -z "$WEBHOOK_URL" ]] && return 0
  curl -sf -X POST -H "Content-Type: application/json" \
    -d "{\"source\":\"fastnetmon\",\"ip\":\"$IP\",\"direction\":\"$DIRECTION\",\"pps\":$PPS,\"action\":\"$ACTION\"}" \
    "$WEBHOOK_URL" >/dev/null 2>&1 || true
}

mikrotik_blackhole() {
  [[ -z "$MIKROTIK_HOST" ]] && return 0
  local act="$1"
  if [[ "$MIKROTIK_METHOD" == "api-ssl" || "$MIKROTIK_METHOD" == "api" ]]; then
    local port="${MIKROTIK_PORT:-8729}"
    local ssl_flag="--ssl"
    if [[ "$MIKROTIK_METHOD" == "api" ]]; then
      port="${MIKROTIK_PORT:-8728}"
      ssl_flag=""
    fi
    python3 "${SCRIPT_DIR}/mikrotik_api.py" \
      --host "$MIKROTIK_HOST" --port "$port" $ssl_flag \
      --user "$MIKROTIK_USER" --pass "$MIKROTIK_PASS" \
      --ros-ver "$MIKROTIK_ROS_VER" --mode "$MIKROTIK_MODE" \
      --list "$MIKROTIK_LIST" --action "$act" \
      --ip "$IP" --pps "$PPS" --timeout "$BAN_TIMEOUT" >>"$LOG_FILE" 2>&1 || true
    log_msg "mikrotik ${MIKROTIK_METHOD} v${MIKROTIK_ROS_VER} ${MIKROTIK_MODE} ${act}"
  elif [[ "$MIKROTIK_METHOD" == "rest" ]]; then
    local port="${MIKROTIK_PORT:-443}"
    local base="https://${MIKROTIK_HOST}:${port}/rest"
    if [[ "$act" == "ban" ]]; then
      if [[ "$MIKROTIK_MODE" == "route" ]]; then
        curl -skf -u "${MIKROTIK_USER}:${MIKROTIK_PASS}" -X PUT "${base}/ip/route" \
          -H "Content-Type: application/json" \
          -d "{\"dst-address\":\"${IP}/32\",\"blackhole\":\"true\",\"comment\":\"fnm-ddos:${IP}\"}" >/dev/null 2>&1 || true
      else
        curl -skf -u "${MIKROTIK_USER}:${MIKROTIK_PASS}" -X PUT "${base}/ip/firewall/address-list" \
          -H "Content-Type: application/json" \
          -d "{\"list\":\"${MIKROTIK_LIST}\",\"address\":\"${IP}\",\"timeout\":\"${BAN_TIMEOUT}\",\"comment\":\"fnm-ddos:${PPS}pps\"}" >/dev/null 2>&1 || true
      fi
      log_msg "mikrotik REST ${MIKROTIK_MODE} blackhole added"
    elif [[ "$act" == "unban" ]]; then
      if [[ "$MIKROTIK_MODE" == "route" ]]; then
        local rid
        rid=$(curl -skf -u "${MIKROTIK_USER}:${MIKROTIK_PASS}" "${base}/ip/route?comment=fnm-ddos:${IP}" | sed -n 's/.*"\\.id":"\([^"]*\)".*/\1/p' | head -n1)
        [[ -n "$rid" ]] && curl -skf -u "${MIKROTIK_USER}:${MIKROTIK_PASS}" -X DELETE "${base}/ip/route/${rid}" >/dev/null 2>&1 || true
      else
        local aid
        aid=$(curl -skf -u "${MIKROTIK_USER}:${MIKROTIK_PASS}" "${base}/ip/firewall/address-list?list=${MIKROTIK_LIST}&address=${IP}" | sed -n 's/.*"\\.id":"\([^"]*\)".*/\1/p' | head -n1)
        [[ -n "$aid" ]] && curl -skf -u "${MIKROTIK_USER}:${MIKROTIK_PASS}" -X DELETE "${base}/ip/firewall/address-list/${aid}" >/dev/null 2>&1 || true
      fi
      log_msg "mikrotik REST ${MIKROTIK_MODE} blackhole removed"
    fi
  elif [[ "$MIKROTIK_METHOD" == "ssh" ]]; then
    local ssh_opts=(-o StrictHostKeyChecking=accept-new -o BatchMode=yes -o ConnectTimeout=4)
    [[ -n "$MIKROTIK_SSH_KEY" ]] && ssh_opts+=(-i "$MIKROTIK_SSH_KEY")
    if [[ "$act" == "ban" ]]; then
      if [[ "$MIKROTIK_MODE" == "route" ]]; then
        local bh_arg="blackhole=yes"
        [[ "$MIKROTIK_ROS_VER" == "6" ]] && bh_arg="type=blackhole"
        ssh "${ssh_opts[@]}" "${MIKROTIK_USER}@${MIKROTIK_HOST}" \
          "/ip route add dst-address=${IP}/32 ${bh_arg} comment=\"fnm-ddos:${IP}\"" >>"$LOG_FILE" 2>&1 || true
      else
        ssh "${ssh_opts[@]}" "${MIKROTIK_USER}@${MIKROTIK_HOST}" \
          "/ip firewall address-list add list=${MIKROTIK_LIST} address=${IP} timeout=${BAN_TIMEOUT} comment=\"fnm-ddos:${PPS}pps\"" >>"$LOG_FILE" 2>&1 || true
      fi
      log_msg "mikrotik SSH v${MIKROTIK_ROS_VER} ${MIKROTIK_MODE} blackhole added"
    elif [[ "$act" == "unban" ]]; then
      if [[ "$MIKROTIK_MODE" == "route" ]]; then
        ssh "${ssh_opts[@]}" "${MIKROTIK_USER}@${MIKROTIK_HOST}" \
          "/ip route remove [find comment=\"fnm-ddos:${IP}\"]" >/dev/null 2>&1 || true
      else
        ssh "${ssh_opts[@]}" "${MIKROTIK_USER}@${MIKROTIK_HOST}" \
          "/ip firewall address-list remove [find list=\"${MIKROTIK_LIST}\" address=\"${IP}\"]" >/dev/null 2>&1 || true
      fi
      log_msg "mikrotik SSH ${MIKROTIK_MODE} blackhole removed"
    fi
  fi
}

if [[ "$ACTION" == "ban" ]]; then
  # 1. Linux nftables
  if command -v nft >/dev/null 2>&1 && nft list table inet dns_ddos >/dev/null 2>&1; then
    if [[ "$IP" == *:* ]]; then
      nft add element inet dns_ddos blacklist_v6 "{ $IP timeout $BAN_TIMEOUT }" 2>/dev/null || true
    else
      nft add element inet dns_ddos blacklist_v4 "{ $IP timeout $BAN_TIMEOUT }" 2>/dev/null || true
    fi
    log_msg "added to nftables inet dns_ddos"
  fi

  # 2. BSD PF
  if command -v pfctl >/dev/null 2>&1; then
    pfctl -t abusive_dns -T add "$IP" 2>/dev/null || true
    log_msg "added to pf table abusive_dns"
  fi

  # 3. DNSdist dynamic block (jika node lokal menjalankan dnsdist)
  if command -v dnsdist >/dev/null 2>&1; then
    dnsdist -c -e "addDynBlocks(makeRule('$IP/32'), 'FastNetMon ban (${PPS} pps)', 300)" >/dev/null 2>&1 || true
    log_msg "added to dnsdist dynblocks"
  fi

  # 4. MikroTik Blackhole (REST API / SSH)
  mikrotik_blackhole "ban"

  send_webhook

elif [[ "$ACTION" == "unban" ]]; then
  if command -v nft >/dev/null 2>&1 && nft list table inet dns_ddos >/dev/null 2>&1; then
    if [[ "$IP" == *:* ]]; then
      nft delete element inet dns_ddos blacklist_v6 "{ $IP }" 2>/dev/null || true
    else
      nft delete element inet dns_ddos blacklist_v4 "{ $IP }" 2>/dev/null || true
    fi
  fi
  if command -v pfctl >/dev/null 2>&1; then
    pfctl -t abusive_dns -T delete "$IP" 2>/dev/null || true
  fi
  mikrotik_blackhole "unban"
  log_msg "unbanned"
  send_webhook
fi
