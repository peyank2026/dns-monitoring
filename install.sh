#!/usr/bin/env bash
set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
MODE="${1:-}"

usage() {
  cat <<'EOF'
Penggunaan:
  sudo ./install.sh server         # Install/update server monitoring utama (Ubuntu/Debian)
  sudo ./install.sh agent-unbound  # Install/update agent Unbound (Ubuntu/Debian)
  sudo ./install.sh agent-bind     # Install/update agent BIND9 (Ubuntu/Debian)

Untuk FreeBSD/OpenBSD, lihat panduan di README.md.
EOF
}

if [[ $EUID -ne 0 ]]; then
  echo "[error] Jalankan sebagai root (sudo)."
  exit 1
fi

case "$MODE" in
  server)
    apt-get update -qq
    apt-get install -y rrdtool nginx curl python3

    mkdir -p /var/lib/unbound-rrd /var/lib/unbound-graph
    cp "${SCRIPT_DIR}/server/setup-rrd.sh" /usr/local/bin/setup-rrd.sh
    cp "${SCRIPT_DIR}/server/unbound-graph.sh" /usr/local/bin/unbound-graph.sh
    cp "${SCRIPT_DIR}/server/index.html" /var/lib/unbound-graph/index.html
    chmod +x /usr/local/bin/setup-rrd.sh /usr/local/bin/unbound-graph.sh

    /usr/local/bin/setup-rrd.sh
    /usr/local/bin/unbound-graph.sh || true
    chown -R www-data:www-data /var/lib/unbound-graph

    echo "[done] Server monitoring terpasang."
    echo "       Cron: */5 * * * * /usr/local/bin/unbound-graph.sh"
    echo "       Nginx: salin server/nginx-dns-stats.conf ke blok server{} Anda."
    ;;
  agent-unbound)
    cp "${SCRIPT_DIR}/agents/unbound-agent.py" /usr/local/bin/dns-agent.py
    chmod +x /usr/local/bin/dns-agent.py
    cp "${SCRIPT_DIR}/agents/systemd/dns-agent.service" /etc/systemd/system/dns-agent.service
    systemctl daemon-reload
    systemctl enable --now dns-agent
    echo "[done] Agent Unbound aktif di port 9100."
    ;;
  agent-bind)
    cp "${SCRIPT_DIR}/agents/bind-agent.py" /usr/local/bin/dns-agent.py
    chmod +x /usr/local/bin/dns-agent.py
    cp "${SCRIPT_DIR}/agents/systemd/dns-agent.service" /etc/systemd/system/dns-agent.service
    systemctl daemon-reload
    systemctl enable --now dns-agent
    echo "[done] Agent BIND9 aktif di port 9100."
    ;;
  *)
    usage
    exit 1
    ;;
esac
