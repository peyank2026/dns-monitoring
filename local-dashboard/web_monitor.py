#!/usr/bin/env python3
"""
Webuzo & Website Health/SSL Monitor for local-dashboard.
Pure Python 3 stdlib — probes configured HTTP/HTTPS URLs and optional
`webuzo-agent.py` endpoints.

Config via `local-dashboard/websites.json` (or `WEBSITES_CONFIG` env) or:
  WEB_TARGETS="https://domain1.com,https://domain2.com"
  WEBUZO_AGENT_URL="http://IP_WEBUZO:9105/metrics"
  WEBUZO_AGENT_TOKEN="shared-secret"
"""

from concurrent.futures import ThreadPoolExecutor
from datetime import datetime, timezone
import json
import os
from pathlib import Path
import socket
import ssl
import threading
import time
from typing import Dict, List, Optional
import urllib.error
import urllib.request
from urllib.parse import urlparse

BASE_DIR = Path(__file__).resolve().parent
WEBSITES_CONFIG = Path(os.environ.get("WEBSITES_CONFIG", str(BASE_DIR / "websites.json")))
PROBE_INTERVAL = max(15, int(os.environ.get("WEB_PROBE_INTERVAL", "30")))


def _load_config() -> dict:
    if WEBSITES_CONFIG.exists():
        try:
            data = json.loads(WEBSITES_CONFIG.read_text(encoding="utf-8"))
            if isinstance(data, dict):
                return {
                    "websites": data.get("websites", []),
                    "agents": data.get("agents", []),
                }
        except Exception:
            pass

    raw_urls = [u.strip() for u in os.environ.get("WEB_TARGETS", "").split(",") if u.strip()]
    agent_url = os.environ.get("WEBUZO_AGENT_URL", "").strip()
    agent_tok = (os.environ.get("WEBUZO_AGENT_TOKEN") or os.environ.get("DNS_AGENT_TOKEN") or "").strip()
    agents = [{"name": "Webuzo Server", "url": agent_url, "token": agent_tok}] if agent_url else []
    return {"websites": raw_urls, "agents": agents}


def _check_ssl_days(hostname: str, port: int = 443) -> Optional[int]:
    try:
        ctx = ssl.create_default_context()
        with socket.create_connection((hostname, port), timeout=4.0) as sock:
            with ctx.wrap_socket(sock, server_hostname=hostname) as ssock:
                cert = ssock.getpeercert()
                not_after = cert.get("notAfter")
                if not_after:
                    exp = datetime.strptime(not_after, "%b %d %H:%M:%S %Y %Z").replace(tzinfo=timezone.utc)
                    return int((exp - datetime.now(timezone.utc)).total_seconds() // 86400)
    except Exception:
        return None
    return None


def _probe_website(item) -> dict:
    url = item["url"] if isinstance(item, dict) else str(item)
    name = item.get("name", url) if isinstance(item, dict) else url
    parsed = urlparse(url)
    t0 = time.monotonic()
    status_code = 0
    err = None
    ok = False
    try:
        req = urllib.request.Request(url, headers={"User-Agent": "dns-monitoring-webcheck/1.0"}, method="GET")
        with urllib.request.urlopen(req, timeout=6.0) as resp:
            status_code = resp.status
            ok = 200 <= status_code < 400
    except urllib.error.HTTPError as he:
        status_code = he.code
        err = f"HTTP {he.code}"
    except Exception as exc:
        err = str(exc)[:120]
    ttfb_ms = round((time.monotonic() - t0) * 1000.0, 1)

    ssl_days = None
    if parsed.scheme == "https" and parsed.hostname:
        ssl_days = _check_ssl_days(parsed.hostname, parsed.port or 443)

    return {
        "name": name,
        "url": url,
        "ok": ok,
        "status_code": status_code,
        "ttfb_ms": ttfb_ms,
        "ssl_days_left": ssl_days,
        "error": err,
    }


def _poll_agent(agent: dict) -> dict:
    url = agent.get("url", "")
    name = agent.get("name", url)
    tok = agent.get("token", "")
    headers = {"User-Agent": "dns-monitoring-webcheck/1.0"}
    if tok:
        headers["X-Auth-Token"] = tok
    try:
        req = urllib.request.Request(url, headers=headers)
        with urllib.request.urlopen(req, timeout=5.0) as resp:
            data = json.loads(resp.read().decode("utf-8"))
            return {"name": name, "url": url, "online": True, "error": None, "data": data}
    except Exception as exc:
        return {"name": name, "url": url, "online": False, "error": str(exc)[:120], "data": None}


class WebuzoMonitor:
    """Periodic background prober for Webuzo agents & website HTTP/SSL health."""

    def __init__(self):
        self.lock = threading.Lock()
        self.cfg = _load_config()
        self.websites_res: List[dict] = []
        self.agents_res: List[dict] = []
        self.updated_at: str = "-"
        self.updated_epoch: int = 0
        if self.has_targets():
            threading.Thread(target=self._loop, daemon=True).start()

    def has_targets(self) -> bool:
        return bool(self.cfg.get("websites") or self.cfg.get("agents"))

    def refresh_now(self):
        self.cfg = _load_config()
        sites = self.cfg.get("websites", [])
        agents = self.cfg.get("agents", [])
        if not sites and not agents:
            with self.lock:
                self.websites_res = []
                self.agents_res = []
                self.updated_epoch = int(time.time())
                self.updated_at = time.strftime("%Y-%m-%d %H:%M:%S %Z")
            return

        with ThreadPoolExecutor(max_workers=8) as pool:
            w_futs = [pool.submit(_probe_website, s) for s in sites]
            a_futs = [pool.submit(_poll_agent, a) for a in agents]
            w_out = [f.result() for f in w_futs]
            a_out = [f.result() for f in a_futs]

        with self.lock:
            self.websites_res = w_out
            self.agents_res = a_out
            self.updated_epoch = int(time.time())
            self.updated_at = time.strftime("%Y-%m-%d %H:%M:%S %Z")

    def _loop(self):
        while True:
            try:
                self.refresh_now()
            except Exception:
                pass
            time.sleep(PROBE_INTERVAL)

    def get_payload(self, force_refresh: bool = False) -> dict:
        if force_refresh:
            self.refresh_now()
        with self.lock:
            sites = list(self.websites_res)
            agents = list(self.agents_res)
            alert_count = sum(1 for w in sites if not w["ok"] or (w.get("ssl_days_left") is not None and w["ssl_days_left"] <= 14))
            for a in agents:
                if not a["online"]:
                    alert_count += 1
                    continue
                d = a.get("data") or {}
                if (d.get("imunify", {}).get("malicious_count") or 0) > 0:
                    alert_count += 1
                if (d.get("clamav", {}).get("recent_found") or 0) > 0:
                    alert_count += 1
            return {
                "configured": self.has_targets(),
                "updated_epoch": self.updated_epoch,
                "updated_at": self.updated_at,
                "alert_count": alert_count,
                "websites": sites,
                "agents": agents,
            }
