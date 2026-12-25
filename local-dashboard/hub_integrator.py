#!/usr/bin/env python3
"""
Unified NOC Hub Integrator for local-dashboard.
Checks live health/reachability of companion NOC services:
  - Switch Monitor (`peyank2026/monitoring`, Node.js default :3000)
  - Ansible Hub (`peyank2026/Ansible-dashboard`, Go default :8082)

Configured via `local-dashboard/hub.json` (or `HUB_CONFIG` env) or env vars:
  SWITCH_MONITOR_URL="http://127.0.0.1:3000"
  SWITCH_MONITOR_PUBLIC_URL="/switch-monitor/"
  ANSIBLE_HUB_URL="http://127.0.0.1:8082"
  ANSIBLE_HUB_PUBLIC_URL="/ansible/"
"""

from concurrent.futures import ThreadPoolExecutor
import json
import os
from pathlib import Path
import time
from typing import List
import urllib.error
import urllib.request

BASE_DIR = Path(__file__).resolve().parent
HUB_CONFIG = Path(os.environ.get("HUB_CONFIG", str(BASE_DIR / "hub.json")))


def _load_hub_services() -> List[dict]:
    if HUB_CONFIG.exists():
        try:
            data = json.loads(HUB_CONFIG.read_text(encoding="utf-8"))
            if isinstance(data, list):
                return data
            if isinstance(data, dict) and isinstance(data.get("services"), list):
                return data["services"]
        except Exception:
            pass

    return [
        {
            "id": "switch-monitor",
            "name": "Switch Monitor (SNMP + ICMP + GenieACS)",
            "repo": "peyank2026/monitoring",
            "url": os.environ.get("SWITCH_MONITOR_URL", "http://127.0.0.1:3000").strip(),
            "public_url": os.environ.get("SWITCH_MONITOR_PUBLIC_URL", "/switch-monitor/").strip(),
            "description": "SNMP interface traffic (MikroTik CRS/Huawei/Cisco/Juniper), optical power, ICMP SmokePing & GenieACS CPE.",
        },
        {
            "id": "ansible-hub",
            "name": "Ansible Hub (Provisioning & Playbooks)",
            "repo": "peyank2026/Ansible-dashboard",
            "url": os.environ.get("ANSIBLE_HUB_URL", "http://127.0.0.1:8082").strip(),
            "public_url": os.environ.get("ANSIBLE_HUB_PUBLIC_URL", "/ansible/").strip(),
            "description": "Multi-platform provisioning & automation untuk MikroTik RouterOS/CRS, Huawei, SD-WAN, FreeBSD & Linux.",
        },
    ]


def _probe_service(svc: dict) -> dict:
    url = svc.get("url", "")
    t0 = time.monotonic()
    online = False
    status_code = 0
    err = None
    if not url:
        return {**svc, "online": False, "status_code": 0, "latency_ms": 0.0, "error": "URL belum diisi"}
    try:
        req = urllib.request.Request(url, headers={"User-Agent": "dns-monitoring-hub/1.0"}, method="GET")
        with urllib.request.urlopen(req, timeout=2.5) as resp:
            status_code = resp.status
            online = 200 <= status_code < 400
    except urllib.error.HTTPError as he:
        # 302 redirect to /login or 401 means the service is up and protecting auth
        status_code = he.code
        online = status_code in (301, 302, 303, 307, 308, 401, 403)
        if not online:
            err = f"HTTP {status_code}"
    except Exception as exc:
        err = str(exc)[:120]

    return {
        "id": svc.get("id", ""),
        "name": svc.get("name", ""),
        "repo": svc.get("repo", ""),
        "url": url,
        "public_url": svc.get("public_url", url),
        "description": svc.get("description", ""),
        "online": online,
        "status_code": status_code,
        "latency_ms": round((time.monotonic() - t0) * 1000.0, 1),
        "error": err,
    }


def get_hub_payload() -> dict:
    services = _load_hub_services()
    with ThreadPoolExecutor(max_workers=4) as pool:
        results = list(pool.map(_probe_service, services))
    return {
        "updated_epoch": int(time.time()),
        "updated_at": time.strftime("%Y-%m-%d %H:%M:%S %Z"),
        "online_count": sum(1 for r in results if r["online"]),
        "total_count": len(results),
        "services": results,
    }
