#!/usr/bin/env python3
"""
Lightweight Webuzo Security & Resource Agent (Python 3 stdlib only).
Runs on the Webuzo server (default port 9105) and exposes read-only JSON
metrics at `/metrics` for the central DNS/Infra monitoring dashboard:
  - CPU, RAM, Disk `/`, Load Average
  - Service status (httpd/nginx/litespeed, mysqld/mariadb, php-fpm, imunify, clamd, fail2ban)
  - Imunify360 / ImunifyAV malicious/suspicious count (if installed)
  - ClamAV recent log summary (if present)
  - Recently modified `.php` files in `/home/*/public_html` (last 24h, capped)

Optional env:
  WEBUZO_AGENT_PORT=9105
  WEBUZO_AGENT_BIND=0.0.0.0
  DNS_AGENT_TOKEN=shared-secret   (or WEBUZO_AGENT_TOKEN)
"""

from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
import json
import os
from pathlib import Path
import shutil
import subprocess
import time

PORT = int(os.environ.get("WEBUZO_AGENT_PORT", "9105"))
BIND = os.environ.get("WEBUZO_AGENT_BIND", "0.0.0.0")
TOKEN = (os.environ.get("WEBUZO_AGENT_TOKEN") or os.environ.get("DNS_AGENT_TOKEN") or "").strip()

SERVICES = [
    "httpd", "apache2", "nginx", "lsws", "mysqld", "mariadb",
    "imunify360", "imunify-antivirus", "clamav-daemon", "clamd", "fail2ban",
]


def _run(cmd, timeout=3.0):
    try:
        res = subprocess.run(cmd, capture_output=True, text=True, timeout=timeout)
        return res.returncode, (res.stdout or "").strip(), (res.stderr or "").strip()
    except Exception as exc:
        return -1, "", str(exc)


def _read_system():
    load1 = 0.0
    try:
        load1 = float(Path("/proc/loadavg").read_text().split()[0])
    except Exception:
        pass

    ram_total_mb = ram_used_mb = 0.0
    try:
        mem = {}
        for line in Path("/proc/meminfo").read_text().splitlines():
            parts = line.split()
            if len(parts) >= 2:
                mem[parts[0].rstrip(":")] = float(parts[1]) / 1024.0
        ram_total_mb = round(mem.get("MemTotal", 0.0), 1)
        avail = mem.get("MemAvailable", mem.get("MemFree", 0.0))
        ram_used_mb = round(max(0.0, ram_total_mb - avail), 1)
    except Exception:
        pass

    disk_pct = 0.0
    try:
        du = shutil.disk_usage("/")
        disk_pct = round((du.used / du.total) * 100.0, 1) if du.total else 0.0
    except Exception:
        pass

    return {
        "load1": round(load1, 2),
        "ram_total_mb": ram_total_mb,
        "ram_used_mb": ram_used_mb,
        "ram_pct": round((ram_used_mb / ram_total_mb) * 100.0, 1) if ram_total_mb > 0 else 0.0,
        "disk_pct": disk_pct,
    }


def _check_services():
    found = {}
    for svc in SERVICES:
        rc, out, _ = _run(["systemctl", "is-active", svc], timeout=1.5)
        if out in ("active", "activating", "failed", "inactive") and rc != -1:
            # Skip services that are completely absent (`unknown` / not-found)
            if out == "inactive":
                _, load_st, _ = _run(["systemctl", "show", "-p", "LoadState", "--value", svc], timeout=1.5)
                if load_st == "not-found":
                    continue
            found[svc] = out
    return found


def _check_imunify():
    for bin_name in ("imunify360-agent", "imunify-antivirus"):
        if shutil.which(bin_name):
            rc, out, err = _run([bin_name, "malware", "malicious", "list", "--json", "--limit", "20"], timeout=4.0)
            if rc == 0 and out:
                try:
                    data = json.loads(out)
                    items = data.get("items") if isinstance(data, dict) else (data if isinstance(data, list) else [])
                    return {"installed": bin_name, "malicious_count": len(items), "error": None}
                except Exception as exc:
                    return {"installed": bin_name, "malicious_count": None, "error": str(exc)[:120]}
            return {"installed": bin_name, "malicious_count": None, "error": err[:120] or "no output"}
    return {"installed": None, "malicious_count": 0, "error": None}


def _check_clamav():
    for log_path in ("/var/log/clamav/clamav.log", "/var/log/clamd.scan", "/var/log/clamav/freshclam.log"):
        p = Path(log_path)
        if p.exists():
            try:
                lines = p.read_text(errors="replace").splitlines()[-30:]
                infected = [ln for ln in lines if "FOUND" in ln]
                return {"log": log_path, "recent_found": len(infected), "last_line": lines[-1][:140] if lines else ""}
            except Exception as exc:
                return {"log": log_path, "recent_found": None, "error": str(exc)[:120]}
    return {"log": None, "recent_found": 0}


def _recent_php_changes():
    # Quick scan for .php files modified in last 24h under /home/*/public_html (capped at 20)
    cmd = ["bash", "-c", "find /home/*/public_html -maxdepth 4 -type f -name '*.php' -mtime -1 2>/dev/null | head -n 20"]
    rc, out, _ = _run(cmd, timeout=3.0)
    files = [ln.strip() for ln in out.splitlines() if ln.strip()] if rc == 0 and out else []
    return files


def collect_snapshot():
    return {
        "ts": int(time.time()),
        "hostname": os.uname().nodename,
        "system": _read_system(),
        "services": _check_services(),
        "imunify": _check_imunify(),
        "clamav": _check_clamav(),
        "recent_php_24h": _recent_php_changes(),
    }


class Handler(BaseHTTPRequestHandler):
    def log_message(self, fmt, *args):
        pass

    def do_GET(self):
        if TOKEN:
            got = (self.headers.get("X-Auth-Token") or "").strip()
            if got != TOKEN:
                self.send_response(403)
                self.end_headers()
                self.wfile.write(b'{"error":"forbidden"}')
                return
        if self.path.split("?")[0] in ("/", "/metrics", "/health"):
            payload = json.dumps(collect_snapshot()).encode("utf-8")
            self.send_response(200)
            self.send_header("Content-Type", "application/json; charset=utf-8")
            self.send_header("Content-Length", str(len(payload)))
            self.end_headers()
            self.wfile.write(payload)
            return
        self.send_response(404)
        self.end_headers()


if __name__ == "__main__":
    print(f"[webuzo-agent] Listening on {BIND}:{PORT}")
    ThreadingHTTPServer((BIND, PORT), Handler).serve_forever()
