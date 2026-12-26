#!/usr/bin/env python3
"""
Local Grafana-style DNS Monitoring Server (Python stdlib only + SQLite).

Supports ALL of these node sources simultaneously (auto-detected or explicit):
  - Repo JSON agents (`unbound-agent.py` / `bind-agent.py`, e.g. http://IP:9100/metrics)
  - Prometheus `unbound_exporter` (e.g. http://IP:9167/metrics)
  - Prometheus `bind_exporter`    (e.g. http://IP:9119/metrics)
  - `dnsdist` webserver JSON API  (e.g. dnsdist:http://IP:8083/api/v1/servers/localhost/statistics)

Configuration priority:
  1. `nodes.json` inside `local-dashboard/` (or path in `NODES_CONFIG` env var)
     See `local-dashboard/nodes.example.json` for a 4-node live template.
  2. Environment variables (`DNSDIST1_URL`, `UNBOUND1_URL`, `UNBOUND2_URL`, `BIND1_URL`, `BIND2_URL`).
  3. Default DEMO mode (realistic simulated DNS cluster + LIVE local host telemetry).

Live nodes NEVER fall back to simulated data: unreachable nodes show real OFFLINE status.
All live samples are persisted in SQLite (`metrics.db` or `DB_PATH`) so 15m..30d stay live across restarts.
"""

import json
import math
import os
import platform
import random
import re
import sqlite3
import subprocess
import sys
import threading
import time
import urllib.error
import urllib.request
from collections import deque
from concurrent.futures import ThreadPoolExecutor
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from typing import Dict, List, Optional, Tuple
from urllib.parse import parse_qs, urlparse

BASE_DIR = Path(__file__).resolve().parent
sys.path.insert(0, str(BASE_DIR))
from parsers import parse_payload, parse_unbound_control_output  # noqa: E402
from top_collector import TopCollector  # noqa: E402
from ddos_detector import DDoSDetector  # noqa: E402
from web_monitor import WebuzoMonitor  # noqa: E402
from hub_integrator import get_hub_payload  # noqa: E402

HOST = os.environ.get("DASH_HOST", "127.0.0.1")
PORT = int(os.environ.get("DASH_PORT", "8080"))
POLL_INTERVAL = max(2, int(os.environ.get("POLL_INTERVAL", "5")))
HTTP_TIMEOUT = float(os.environ.get("DNS_POLL_TIMEOUT", "4.0"))
DB_PATH = Path(os.environ.get("DB_PATH", str(BASE_DIR / "metrics.db")))
NODES_CONFIG_PATH = Path(os.environ.get("NODES_CONFIG", str(BASE_DIR / "nodes.json")))
REPO_DIR = BASE_DIR.parent
CLASSIC_HTML = REPO_DIR / "server" / "index.html"
GLOBAL_AGENT_TOKEN = os.environ.get("DNS_AGENT_TOKEN", "").strip()
GLOBAL_DNSDIST_KEY = os.environ.get("DNSDIST_API_KEY", "").strip()

DEFAULT_DEMO_NODES = [
    {
        "id": "dnsdist1",
        "name": "DNSdist 1",
        "title": "DNSdist 1 - Packet Cache (Local Frontend)",
        "engine": "DNSdist",
        "os": "Ubuntu 24.04",
        "role": "Frontend LB + Packet Cache",
        "url": "",
        "format": "dnsdist",
        "base_qps": 1850.0,
        "base_hit": 0.875,
        "base_rtt": 2.4,
        "base_rrset_mb": 420.0,
        "base_msg_mb": 0.0,
        "base_cpu": 22.0,
        "base_ram": 41.0,
        "ram_total_mb": 16384,
        "uptime_base": 86400 * 14 + 3600 * 7,
    },
    {
        "id": "unbound1",
        "name": "DNS 1 - Unbound",
        "title": "DNS 1 - Unbound Resolver (Local / Ubuntu)",
        "engine": "Unbound",
        "os": "Ubuntu 24.04",
        "role": "Primary Recursive",
        "url": "",
        "format": "agent",
        "base_qps": 760.0,
        "base_hit": 0.815,
        "base_rtt": 18.5,
        "base_rrset_mb": 610.0,
        "base_msg_mb": 290.0,
        "base_cpu": 28.0,
        "base_ram": 52.0,
        "ram_total_mb": 16384,
        "uptime_base": 86400 * 21 + 3600 * 3,
    },
    {
        "id": "unbound2",
        "name": "DNS 2 - OpenBSD",
        "title": "DNS 2 - Unbound Resolver (OpenBSD)",
        "engine": "Unbound",
        "os": "OpenBSD 7.6",
        "role": "Secondary Recursive",
        "url": "",
        "format": "agent",
        "base_qps": 540.0,
        "base_hit": 0.785,
        "base_rtt": 23.0,
        "base_rrset_mb": 465.0,
        "base_msg_mb": 215.0,
        "base_cpu": 19.0,
        "base_ram": 38.0,
        "ram_total_mb": 8192,
        "uptime_base": 86400 * 39 + 3600 * 11,
    },
    {
        "id": "bind1",
        "name": "DNS 3 - BIND Ubuntu",
        "title": "DNS 3 - BIND9 Resolver (Ubuntu)",
        "engine": "BIND9",
        "os": "Ubuntu 24.04",
        "role": "BIND9 Recursive + RPZ",
        "url": "",
        "format": "agent",
        "base_qps": 620.0,
        "base_hit": 0.76,
        "base_rtt": 27.5,
        "base_rrset_mb": 520.0,
        "base_msg_mb": 140.0,
        "base_cpu": 31.0,
        "base_ram": 49.0,
        "ram_total_mb": 16384,
        "uptime_base": 86400 * 18 + 3600 * 15,
    },
    {
        "id": "bind2",
        "name": "DNS 4 - BIND FreeBSD",
        "title": "DNS 4 - BIND9 Resolver (FreeBSD)",
        "engine": "BIND9",
        "os": "FreeBSD 14.1",
        "role": "BIND9 Recursive Backup",
        "url": "",
        "format": "agent",
        "base_qps": 410.0,
        "base_hit": 0.74,
        "base_rtt": 31.2,
        "base_rrset_mb": 340.0,
        "base_msg_mb": 95.0,
        "base_cpu": 16.0,
        "base_ram": 34.0,
        "ram_total_mb": 8192,
        "uptime_base": 86400 * 44 + 3600 * 2,
    },
]

RANGE_CONFIG = {
    "15m": {"seconds": 900, "step": 5, "label": "Last 15 minutes"},
    "1h": {"seconds": 3600, "step": 15, "label": "Last 1 hour"},
    "6h": {"seconds": 21600, "step": 90, "label": "Last 6 hours"},
    "24h": {"seconds": 86400, "step": 300, "label": "Last 24 hours"},
    "7d": {"seconds": 604800, "step": 1800, "label": "Last 7 days"},
    "30d": {"seconds": 2592000, "step": 7200, "label": "Last 30 days"},
}

START_TIME = time.time()


def _parse_url_prefix(raw_url: str, explicit_fmt: str = "auto") -> Tuple[str, str]:
    """Support optional prefixes: dnsdist:, agent:, unbound_exporter:, bind_exporter:, prom:, local."""
    raw = (raw_url or "").strip()
    fmt = (explicit_fmt or "auto").strip().lower()
    if raw.lower() in ("local", "unbound_local"):
        return "local", "unbound_local"
    for prefix, mapped in (
        ("dnsdist:", "dnsdist"),
        ("agent:", "agent"),
        ("unbound_exporter:", "unbound_exporter"),
        ("bind_exporter:", "bind_exporter"),
        ("unbound_local:", "unbound_local"),
        ("prom:", "auto"),
    ):
        if raw.lower().startswith(prefix):
            return raw[len(prefix) :].strip(), (mapped if fmt == "auto" else fmt)
    return raw, fmt


def load_node_configs() -> Tuple[List[dict], str]:
    """Load live nodes from nodes.json or env vars; else return demo nodes."""
    if NODES_CONFIG_PATH.exists():
        raw_list = json.loads(NODES_CONFIG_PATH.read_text(encoding="utf-8"))
        nodes = []
        for idx, item in enumerate(raw_list):
            url, fmt = _parse_url_prefix(item.get("url") or item.get("source") or "", item.get("format", "auto"))
            nodes.append({
                "id": str(item.get("id") or f"dns{idx + 1}"),
                "name": str(item.get("name") or item.get("id") or f"DNS {idx + 1}"),
                "title": str(item.get("title") or item.get("name") or item.get("id") or f"DNS {idx + 1}"),
                "engine": str(item.get("engine") or "DNS"),
                "os": str(item.get("os") or "Remote"),
                "role": str(item.get("role") or "DNS Resolver"),
                "url": url,
                "format": fmt,
                "token": str(item.get("token") or GLOBAL_AGENT_TOKEN).strip(),
                "api_key": str(item.get("api_key") or GLOBAL_DNSDIST_KEY).strip(),
                "is_live": bool(url),
                "ram_total_mb": int(item.get("ram_total_mb") or 0),
                "base_qps": 0.0,
                "base_hit": 0.8,
                "base_rtt": 10.0,
                "base_rrset_mb": 0.0,
                "base_msg_mb": 0.0,
                "base_cpu": 0.0,
                "base_ram": 0.0,
                "uptime_base": 0,
            })
        if nodes:
            return nodes, f"config:{NODES_CONFIG_PATH.name}"

    env_map = {
        "dnsdist1": os.environ.get("DNSDIST1_URL", "").strip(),
        "unbound1": os.environ.get("UNBOUND1_URL", "").strip(),
        "unbound2": os.environ.get("UNBOUND2_URL", "").strip(),
        "bind1": os.environ.get("BIND1_URL", "").strip(),
        "bind2": os.environ.get("BIND2_URL", "").strip(),
    }
    if any(env_map.values()):
        nodes = []
        for base in DEFAULT_DEMO_NODES:
            raw_u = env_map.get(base["id"], "")
            if not raw_u:
                continue  # only include nodes explicitly configured in live env mode
            url, fmt = _parse_url_prefix(raw_u, "auto")
            nodes.append({
                **base,
                "url": url,
                "format": fmt,
                "token": GLOBAL_AGENT_TOKEN,
                "api_key": GLOBAL_DNSDIST_KEY,
                "is_live": True,
            })
        return nodes, "env"

    return [{**n, "is_live": False, "token": "", "api_key": ""} for n in DEFAULT_DEMO_NODES], "demo"


def _diurnal_factor(ts: float, seed_offset: float = 0.0) -> float:
    hour = ((ts + 7 * 3600) % 86400) / 3600.0
    base = 0.62 + 0.38 * math.sin((hour - 6.5) / 24.0 * 2 * math.pi)
    evening = 0.24 * math.exp(-((hour - 20.5) ** 2) / 10.0)
    wave = 0.07 * math.sin(ts / 1100.0 + seed_offset) + 0.04 * math.cos(ts / 370.0 + seed_offset * 1.7)
    return max(0.28, base + evening + wave)


def _clamp(val: float, lo: float, hi: float) -> float:
    return max(lo, min(hi, val))


def _read_sysctl(key: str) -> str:
    try:
        return subprocess.run(["sysctl", "-n", key], capture_output=True, text=True, timeout=2, check=True).stdout.strip()
    except Exception:
        return ""


class SQLiteStore:
    """Lightweight persistent time-series store for live DNS & host samples."""

    def __init__(self, path: Path):
        self.path = path
        self.lock = threading.Lock()
        self.conn = sqlite3.connect(str(path), check_same_thread=False)
        self.conn.execute("PRAGMA journal_mode=WAL;")
        self.conn.execute("PRAGMA synchronous=NORMAL;")
        self._init_schema()
        self._last_prune = 0.0

    def _init_schema(self):
        with self.lock:
            self.conn.executescript(
                """
                CREATE TABLE IF NOT EXISTS dns_samples (
                    node_id TEXT NOT NULL,
                    ts INTEGER NOT NULL,
                    hits REAL, miss REAL, total_qps REAL, hit_ratio REAL,
                    noerror REAL, nxdomain REAL, servfail REAL, refused REAL, bogus REAL,
                    prefetch REAL, expired REAL,
                    rtt_ms REAL, rtt_median_ms REAL,
                    mem_rrset_mb REAL, mem_msg_mb REAL,
                    cpu_pct REAL, ram_pct REAL,
                    PRIMARY KEY (node_id, ts)
                );
                CREATE INDEX IF NOT EXISTS idx_dns_ts ON dns_samples(node_id, ts);

                CREATE TABLE IF NOT EXISTS host_samples (
                    ts INTEGER PRIMARY KEY,
                    cpu_pct REAL, load1 REAL,
                    ram_used_mb REAL, ram_cached_mb REAL, ram_free_mb REAL,
                    rx_bps REAL, tx_bps REAL
                );
                """
            )
            self.conn.commit()

    def write_dns(self, node_id: str, pt: dict):
        with self.lock:
            self.conn.execute(
                """
                INSERT OR REPLACE INTO dns_samples (
                    node_id, ts, hits, miss, total_qps, hit_ratio,
                    noerror, nxdomain, servfail, refused, bogus,
                    prefetch, expired, rtt_ms, rtt_median_ms,
                    mem_rrset_mb, mem_msg_mb, cpu_pct, ram_pct
                ) VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)
                """,
                (
                    node_id, pt["ts"], pt["hits"], pt["miss"], pt["total_qps"], pt["hit_ratio"],
                    pt["noerror"], pt["nxdomain"], pt["servfail"], pt["refused"], pt["bogus"],
                    pt["prefetch"], pt["expired"], pt["rtt_ms"], pt["rtt_median_ms"],
                    pt["mem_rrset_mb"], pt["mem_msg_mb"], pt["cpu_pct"], pt["ram_pct"],
                ),
            )
            self.conn.commit()
            self._maybe_prune()

    def write_host(self, pt: dict):
        with self.lock:
            self.conn.execute(
                """
                INSERT OR REPLACE INTO host_samples (
                    ts, cpu_pct, load1, ram_used_mb, ram_cached_mb, ram_free_mb, rx_bps, tx_bps
                ) VALUES (?,?,?,?,?,?,?,?)
                """,
                (
                    pt["ts"], pt["cpu_pct"], pt["load1"],
                    pt["ram_used_mb"], pt["ram_cached_mb"], pt["ram_free_mb"],
                    pt["rx_bps"], pt["tx_bps"],
                ),
            )
            self.conn.commit()

    def _maybe_prune(self):
        now = time.time()
        if now - self._last_prune < 3600:
            return
        self._last_prune = now
        cutoff = int(now - 32 * 86400)
        self.conn.execute("DELETE FROM dns_samples WHERE ts < ?", (cutoff,))
        self.conn.execute("DELETE FROM host_samples WHERE ts < ?", (cutoff,))
        self.conn.commit()

    def query_dns(self, node_id: str, since_ts: int, max_points: int = 260) -> List[dict]:
        with self.lock:
            cur = self.conn.execute(
                """
                SELECT ts, hits, miss, total_qps, hit_ratio,
                       noerror, nxdomain, servfail, refused, bogus,
                       prefetch, expired, rtt_ms, rtt_median_ms,
                       mem_rrset_mb, mem_msg_mb, cpu_pct, ram_pct
                FROM dns_samples
                WHERE node_id = ? AND ts >= ?
                ORDER BY ts ASC
                """,
                (node_id, since_ts),
            )
            rows = cur.fetchall()
        keys = (
            "ts", "hits", "miss", "total_qps", "hit_ratio",
            "noerror", "nxdomain", "servfail", "refused", "bogus",
            "prefetch", "expired", "rtt_ms", "rtt_median_ms",
            "mem_rrset_mb", "mem_msg_mb", "cpu_pct", "ram_pct",
        )
        return self._downsample([dict(zip(keys, r)) for r in rows], max_points)

    def query_host(self, since_ts: int, max_points: int = 260) -> List[dict]:
        with self.lock:
            cur = self.conn.execute(
                """
                SELECT ts, cpu_pct, load1, ram_used_mb, ram_cached_mb, ram_free_mb, rx_bps, tx_bps
                FROM host_samples
                WHERE ts >= ?
                ORDER BY ts ASC
                """,
                (since_ts,),
            )
            rows = cur.fetchall()
        keys = ("ts", "cpu_pct", "load1", "ram_used_mb", "ram_cached_mb", "ram_free_mb", "rx_bps", "tx_bps")
        return self._downsample([dict(zip(keys, r)) for r in rows], max_points)

    def count_dns(self, node_id: str) -> int:
        with self.lock:
            row = self.conn.execute("SELECT COUNT(*) FROM dns_samples WHERE node_id = ?", (node_id,)).fetchone()
            return int(row[0]) if row else 0

    @staticmethod
    def _downsample(items: List[dict], max_points: int) -> List[dict]:
        n = len(items)
        if n <= max_points or max_points <= 2:
            return items
        bucket = n / max_points
        out = []
        for i in range(max_points):
            lo = int(i * bucket)
            hi = min(n, int((i + 1) * bucket))
            if hi <= lo:
                continue
            chunk = items[lo:hi]
            avg = {"ts": chunk[-1]["ts"]}
            for k in chunk[0].keys():
                if k == "ts":
                    continue
                vals = [c[k] for c in chunk if c[k] is not None]
                avg[k] = round(sum(vals) / len(vals), 2) if vals else 0.0
            out.append(avg)
        return out


class HostMetricsCollector:
    """Collects real host telemetry on macOS or Linux."""

    def __init__(self):
        self.os_name = platform.system()
        self.hostname = platform.node()
        self.arch = platform.machine()
        self.ncpu = os.cpu_count() or 1
        self._prev_net = None
        self._prev_net_ts = None
        self._prev_linux_cpu = None
        self.interface = "auto"

    def _read_macos_net(self):
        try:
            out = subprocess.run(["netstat", "-ib"], capture_output=True, text=True, timeout=2).stdout
            best = None
            for line in out.splitlines()[1:]:
                if "<Link#" not in line:
                    continue
                parts = line.split()
                if len(parts) < 10:
                    continue
                iface = parts[0].rstrip("*")
                if iface.startswith(("lo", "gif", "stf", "awdl", "llw", "utun", "bridge")):
                    continue
                try:
                    ibytes = int(parts[-5])
                    obytes = int(parts[-2])
                except ValueError:
                    continue
                score = ibytes + obytes
                if best is None or score > best[0]:
                    best = (score, iface, ibytes, obytes)
            if best:
                return best[1], best[2], best[3]
        except Exception:
            pass
        return "lo0", 0, 0

    def _read_linux_net(self):
        best = None
        try:
            with open("/proc/net/dev", "r", encoding="utf-8") as f:
                for line in f.readlines()[2:]:
                    if ":" not in line:
                        continue
                    iface, rest = line.split(":", 1)
                    iface = iface.strip()
                    if iface == "lo":
                        continue
                    cols = rest.split()
                    if len(cols) >= 10:
                        rx, tx = int(cols[0]), int(cols[8])
                        score = rx + tx
                        if best is None or score > best[0]:
                            best = (score, iface, rx, tx)
        except Exception:
            pass
        if best:
            return best[1], best[2], best[3]
        return "eth0", 0, 0

    def sample(self) -> dict:
        now = time.time()
        cpu_pct = 0.0
        load1 = load5 = load15 = 0.0
        ram_total_mb = ram_used_mb = ram_cached_mb = ram_free_mb = 0.0
        uptime_sec = 0
        rx_bps = tx_bps = 0.0
        live_host = False

        if self.os_name == "Darwin":
            live_host = True
            nums = re.findall(r"\d+\.\d+", _read_sysctl("vm.loadavg"))
            if len(nums) >= 3:
                load1, load5, load15 = float(nums[0]), float(nums[1]), float(nums[2])
            mem_raw = _read_sysctl("hw.memsize")
            if mem_raw.isdigit():
                ram_total_mb = int(mem_raw) / (1024.0 * 1024.0)
            try:
                vm = subprocess.run(["vm_stat"], capture_output=True, text=True, timeout=2).stdout
                m_ps = re.search(r"page size of (\d+) bytes", vm)
                page_size = int(m_ps.group(1)) if m_ps else 4096
                pages = {}
                for line in vm.splitlines():
                    m = re.match(r"([^:]+):\s+(\d+)\.", line)
                    if m:
                        pages[m.group(1).strip()] = int(m.group(2))
                active = pages.get("Pages active", 0) * page_size / (1024.0 * 1024.0)
                wired = pages.get("Pages wired down", 0) * page_size / (1024.0 * 1024.0)
                compressed = pages.get("Pages occupied by compressor", 0) * page_size / (1024.0 * 1024.0)
                inactive = pages.get("Pages inactive", 0) * page_size / (1024.0 * 1024.0)
                spec = pages.get("Pages speculative", 0) * page_size / (1024.0 * 1024.0)
                ram_used_mb = active + wired + compressed
                ram_cached_mb = inactive + spec
                ram_free_mb = max(0.0, ram_total_mb - ram_used_mb - ram_cached_mb)
            except Exception:
                pass
            try:
                top_out = subprocess.run(["top", "-l", "1", "-n", "0"], capture_output=True, text=True, timeout=3).stdout
                m = re.search(r"CPU usage:\s*([\d.]+)%\s*user,\s*([\d.]+)%\s*sys,\s*([\d.]+)%\s*idle", top_out)
                if m:
                    cpu_pct = _clamp(float(m.group(1)) + float(m.group(2)), 0.0, 100.0)
            except Exception:
                cpu_pct = _clamp((load1 / max(1, self.ncpu)) * 100.0, 0.0, 100.0)
            m_bt = re.search(r"sec\s*=\s*(\d+)", _read_sysctl("kern.boottime"))
            if m_bt:
                uptime_sec = max(0, int(now) - int(m_bt.group(1)))
            iface, rx_b, tx_b = self._read_macos_net()
            self.interface = iface
            if self._prev_net is not None and self._prev_net_ts is not None:
                dt = max(0.5, now - self._prev_net_ts)
                if iface == self._prev_net[0]:
                    rx_bps = max(0.0, (rx_b - self._prev_net[1]) * 8.0 / dt)
                    tx_bps = max(0.0, (tx_b - self._prev_net[2]) * 8.0 / dt)
            self._prev_net = (iface, rx_b, tx_b)
            self._prev_net_ts = now

        elif os.path.exists("/proc/stat"):
            live_host = True
            try:
                with open("/proc/stat", "r", encoding="utf-8") as f:
                    line = f.readline()
                vals = [int(x) for x in line.split()[1:]]
                while len(vals) < 8:
                    vals.append(0)
                if self._prev_linux_cpu is not None:
                    d = [b - a for a, b in zip(self._prev_linux_cpu, vals)]
                    tot = sum(d) or 1
                    idle = d[3] + d[4]
                    cpu_pct = _clamp((tot - idle) / tot * 100.0, 0.0, 100.0)
                self._prev_linux_cpu = vals
            except Exception:
                pass
            try:
                with open("/proc/loadavg", "r", encoding="utf-8") as f:
                    parts = f.read().split()
                    load1, load5, load15 = float(parts[0]), float(parts[1]), float(parts[2])
            except Exception:
                pass
            try:
                mem = {}
                with open("/proc/meminfo", "r", encoding="utf-8") as f:
                    for line in f:
                        p = line.split()
                        if len(p) >= 2:
                            mem[p[0].rstrip(":")] = int(p[1])
                ram_total_mb = mem.get("MemTotal", 0) / 1024.0
                ram_free_mb = mem.get("MemFree", 0) / 1024.0
                ram_cached_mb = (mem.get("Buffers", 0) + mem.get("Cached", 0)) / 1024.0
                ram_used_mb = max(0.0, ram_total_mb - ram_free_mb - ram_cached_mb)
            except Exception:
                pass
            try:
                with open("/proc/uptime", "r", encoding="utf-8") as f:
                    uptime_sec = int(float(f.read().split()[0]))
            except Exception:
                pass
            iface, rx_b, tx_b = self._read_linux_net()
            self.interface = iface
            if self._prev_net is not None and self._prev_net_ts is not None:
                dt = max(0.5, now - self._prev_net_ts)
                if iface == self._prev_net[0]:
                    rx_bps = max(0.0, (rx_b - self._prev_net[1]) * 8.0 / dt)
                    tx_bps = max(0.0, (tx_b - self._prev_net[2]) * 8.0 / dt)
            self._prev_net = (iface, rx_b, tx_b)
            self._prev_net_ts = now

        ram_pct = (ram_used_mb / ram_total_mb * 100.0) if ram_total_mb > 0 else 0.0
        return {
            "ts": int(now),
            "live": live_host,
            "os": f"{self.os_name} ({self.arch})",
            "hostname": self.hostname,
            "cores": self.ncpu,
            "interface": self.interface,
            "uptime_sec": uptime_sec,
            "cpu_pct": round(cpu_pct, 1),
            "load1": round(load1, 2),
            "load5": round(load5, 2),
            "load15": round(load15, 2),
            "ram_used_mb": round(ram_used_mb, 1),
            "ram_cached_mb": round(ram_cached_mb, 1),
            "ram_free_mb": round(ram_free_mb, 1),
            "ram_total_mb": round(ram_total_mb, 1),
            "ram_pct": round(ram_pct, 1),
            "rx_bps": round(rx_bps, 0),
            "tx_bps": round(tx_bps, 0),
        }


def fetch_live_node(node: dict) -> Tuple[Optional[dict], Optional[str]]:
    """Fetch and parse a single live DNS node endpoint (HTTP or local unbound-control)."""
    url = node["url"]
    if node.get("format") == "unbound_local" or url == "local":
        cmd = [os.environ.get("UNBOUND_CONTROL", "unbound-control")]
        conf = os.environ.get("UNBOUND_CONF", "").strip()
        if conf:
            cmd.extend(["-c", conf])
        cmd.append("stats_noreset")
        try:
            res = subprocess.run(cmd, capture_output=True, text=True, timeout=HTTP_TIMEOUT, check=True)
            return parse_unbound_control_output(res.stdout), None
        except FileNotFoundError:
            return None, f"binary not found: {cmd[0]}"
        except subprocess.TimeoutExpired:
            return None, "unbound-control timed out"
        except subprocess.CalledProcessError as exc:
            return None, (exc.stderr or str(exc)).strip()[:120]
        except Exception as exc:
            return None, str(exc)[:120]

    headers = {"Accept": "application/json, text/plain; version=0.0.4, */*"}
    if node.get("format") == "dnsdist" and node.get("api_key"):
        headers["X-API-Key"] = node["api_key"]
    elif node.get("token"):
        headers["X-Auth-Token"] = node["token"]
    try:
        req = urllib.request.Request(url, headers=headers)
        with urllib.request.urlopen(req, timeout=HTTP_TIMEOUT) as resp:
            body = resp.read().decode("utf-8", errors="replace")
        parsed = parse_payload(body, node.get("format", "auto"))
        return parsed, None
    except urllib.error.HTTPError as exc:
        return None, f"HTTP {exc.code} {exc.reason}"
    except urllib.error.URLError as exc:
        return None, str(exc.reason)[:120]
    except Exception as exc:
        return None, str(exc)[:120]


class MonitoringStore:
    def __init__(self):
        self.nodes, self.config_source = load_node_configs()
        self.is_live_mode = any(n["is_live"] for n in self.nodes)
        self.lock = threading.Lock()
        self.db = SQLiteStore(DB_PATH) if self.is_live_mode else None
        self.host_collector = HostMetricsCollector()
        self.latest_host = self.host_collector.sample()
        self.host_ring = deque(maxlen=240)
        self.host_ring.append(self.latest_host)

        self.live_ring: Dict[str, deque] = {n["id"]: deque(maxlen=240) for n in self.nodes}
        self.prev_raw: Dict[str, Tuple[float, dict]] = {}  # node_id -> (ts, counters)
        self.node_state: Dict[str, dict] = {}
        self.node_counters: Dict[str, dict] = {}

        if self.is_live_mode:
            for n in self.nodes:
                self.node_state[n["id"]] = {
                    "online": False,
                    "mode": "live",
                    "detected_format": n["format"],
                    "last_error": "Waiting for first poll...",
                    "last_poll_ts": 0,
                    "uptime_sec": 0,
                    "ram_used_mb": 0.0,
                    "ram_total_mb": float(n.get("ram_total_mb") or 0),
                    "qtype": {},
                    "protocol": {},
                    "dnssec": {"secure": 0, "insecure": 0, "bogus": 0},
                    "totals": {
                        "hits": 0, "miss": 0, "noerror": 0, "nxdomain": 0,
                        "servfail": 0, "refused": 0, "bogus": 0, "prefetch": 0, "expired": 0,
                    },
                    "latest": None,
                }
            # Trigger first immediate poll in background so server starts instantaneously
            threading.Thread(target=self.tick, daemon=True).start()
        else:
            self._init_demo_counters()
            self._seed_demo_tail()

    def _init_demo_counters(self):
        rng = random.Random(42)
        for n in self.nodes:
            uptime = n["uptime_base"]
            avg_qps = n["base_qps"] * 0.72
            total_q = int(avg_qps * uptime * 0.15)
            hits = int(total_q * n["base_hit"])
            miss = total_q - hits
            self.node_counters[n["id"]] = {
                "hits": hits, "miss": miss,
                "noerror": int(total_q * 0.87), "nxdomain": int(total_q * 0.105),
                "servfail": int(total_q * 0.008), "refused": int(total_q * 0.011),
                "bogus": int(total_q * 0.0012), "prefetch": int(total_q * 0.06),
                "expired": int(total_q * 0.014),
                "uptime_sec": uptime + rng.randint(0, 600),
                "seed": rng.random() * 100.0,
            }
            self.node_state[n["id"]] = {
                "online": True, "mode": "simulated", "detected_format": n["format"],
                "last_error": None, "last_poll_ts": int(time.time()),
            }

    def _make_dns_point(self, n: dict, ts: float, step_sec: float = 5.0, update_counters: bool = False) -> dict:
        rng = random.Random(int(ts // max(1, step_sec)) * 31 + sum(ord(c) for c in n["id"]))
        seed_off = self.node_counters[n["id"]]["seed"]
        factor = _diurnal_factor(ts, seed_off)
        spike = rng.uniform(1.18, 1.52) if rng.random() < 0.035 else 1.0
        total_qps = max(20.0, n["base_qps"] * factor * spike * rng.uniform(0.92, 1.08))
        hit_ratio = _clamp(n["base_hit"] + 0.04 * math.sin(ts / 4800.0 + seed_off) + rng.uniform(-0.025, 0.025), 0.52, 0.96)
        hits = total_qps * hit_ratio
        miss = total_qps - hits
        nx_share = _clamp(0.095 + 0.035 * max(0.0, math.sin(ts / 2900.0 + seed_off)) + rng.uniform(-0.012, 0.018), 0.03, 0.22)
        sf_spike = rng.uniform(0.015, 0.045) if rng.random() < 0.03 else 0.0
        sf_share = _clamp(0.005 + sf_spike + rng.uniform(0.0, 0.006), 0.001, 0.08)
        ref_share = _clamp(0.009 + rng.uniform(-0.003, 0.008), 0.001, 0.04)
        bogus_share = _clamp(0.001 + (rng.uniform(0.002, 0.006) if rng.random() < 0.02 else 0.0), 0.0002, 0.015)
        nxdomain = total_qps * nx_share
        servfail = total_qps * sf_share
        refused = total_qps * ref_share
        bogus = total_qps * bogus_share
        noerror = max(0.0, total_qps - nxdomain - servfail - refused)
        prefetch = total_qps * _clamp(0.055 + rng.uniform(-0.01, 0.015), 0.01, 0.14)
        expired = total_qps * _clamp(0.011 + (0.015 if sf_spike > 0 else 0.0) + rng.uniform(-0.004, 0.006), 0.001, 0.06)
        rtt_spike = rng.uniform(8.0, 26.0) if sf_spike > 0 else 0.0
        rtt_avg = max(0.6, n["base_rtt"] * (0.85 + 0.3 * factor) + rtt_spike + rng.uniform(-2.0, 3.0))
        rtt_med = max(0.4, rtt_avg * rng.uniform(0.62, 0.78))
        mem_rrset_mb = n["base_rrset_mb"] * (0.90 + 0.14 * factor + rng.uniform(-0.02, 0.03))
        mem_msg_mb = n["base_msg_mb"] * (0.88 + 0.16 * factor + rng.uniform(-0.02, 0.03)) if n["base_msg_mb"] > 0 else 0.0
        cpu_pct = _clamp(n["base_cpu"] * (0.65 + 0.55 * factor * spike) + rng.uniform(-2.5, 3.2), 3.0, 96.0)
        ram_pct = _clamp(n["base_ram"] + 5.0 * (factor - 0.7) + rng.uniform(-1.0, 1.2), 12.0, 92.0)

        if update_counters:
            c = self.node_counters[n["id"]]
            for k, v in (("hits", hits), ("miss", miss), ("noerror", noerror), ("nxdomain", nxdomain),
                         ("servfail", servfail), ("refused", refused), ("bogus", bogus),
                         ("prefetch", prefetch), ("expired", expired)):
                c[k] += int(v * step_sec)
            c["uptime_sec"] += int(step_sec)

        return {
            "ts": int(ts), "hits": round(hits, 2), "miss": round(miss, 2), "total_qps": round(total_qps, 2),
            "hit_ratio": round(hit_ratio * 100.0, 2), "noerror": round(noerror, 2), "nxdomain": round(nxdomain, 2),
            "servfail": round(servfail, 2), "refused": round(refused, 2), "bogus": round(bogus, 2),
            "prefetch": round(prefetch, 2), "expired": round(expired, 2),
            "rtt_ms": round(rtt_avg, 2), "rtt_median_ms": round(rtt_med, 2),
            "mem_rrset_mb": round(mem_rrset_mb, 1), "mem_msg_mb": round(mem_msg_mb, 1),
            "cpu_pct": round(cpu_pct, 1), "ram_pct": round(ram_pct, 1),
        }

    def _seed_demo_tail(self):
        now = int(time.time())
        step = 5
        for n in self.nodes:
            for i in range(180, 0, -1):
                self.live_ring[n["id"]].append(self._make_dns_point(n, now - i * step, step_sec=step, update_counters=False))
        h = self.latest_host
        for i in range(180, 0, -1):
            jitter = math.sin(i / 7.0) * 3.5 + math.cos(i / 13.0) * 2.0
            self.host_ring.appendleft({
                **h, "ts": now - i * step,
                "cpu_pct": round(_clamp(h["cpu_pct"] + jitter, 1.0, 99.0), 1),
                "load1": round(max(0.05, h["load1"] + jitter * 0.04), 2),
                "rx_bps": round(max(5000.0, h["rx_bps"] + abs(jitter) * 42000.0), 0),
                "tx_bps": round(max(5000.0, h["tx_bps"] + abs(jitter) * 31000.0), 0),
            })

    def tick(self):
        now = time.time()
        host_sample = self.host_collector.sample()
        if self.db:
            self.db.write_host(host_sample)

        live_results = {}
        if self.is_live_mode:
            with ThreadPoolExecutor(max_workers=min(8, max(1, len(self.nodes)))) as pool:
                futs = {n["id"]: pool.submit(fetch_live_node, n) for n in self.nodes if n["is_live"]}
                for nid, fut in futs.items():
                    live_results[nid] = fut.result()

        with self.lock:
            self.latest_host = host_sample
            self.host_ring.append(host_sample)

            for n in self.nodes:
                nid = n["id"]
                if not n["is_live"]:
                    pt = self._make_dns_point(n, now, step_sec=float(POLL_INTERVAL), update_counters=True)
                    self.live_ring[nid].append(pt)
                    continue

                parsed, err = live_results.get(nid, (None, "not polled"))
                st = self.node_state[nid]
                st["last_poll_ts"] = int(now)

                if parsed is None:
                    st["online"] = False
                    st["last_error"] = err or "unreachable"
                    continue

                st["online"] = bool(parsed.get("online", True))
                st["last_error"] = None if st["online"] else "exporter reported up=0"
                st["detected_format"] = parsed.get("format", n["format"])
                st["uptime_sec"] = int(parsed.get("uptime_sec") or 0)
                if parsed.get("engine") and n.get("engine") == "DNS":
                    n["engine"] = parsed["engine"]

                counters = parsed["counters"]
                gauges = parsed["gauges"]
                st["totals"] = {k: int(v) for k, v in counters.items()}
                st["qtype"] = parsed.get("qtype", {})
                st["protocol"] = parsed.get("protocol", {})
                st["dnssec"] = parsed.get("dnssec", {"secure": 0, "insecure": 0, "bogus": 0})
                # For local unbound_control or local dnsdist, fill host CPU/RAM gauges if missing
                if gauges.get("cpu_pct") is None and (
                    n.get("format") == "unbound_local"
                    or "127.0.0.1" in n.get("url", "")
                    or "localhost" in n.get("url", "")
                ):
                    gauges["cpu_pct"] = host_sample.get("cpu_pct")
                    gauges["ram_pct"] = host_sample.get("ram_pct")
                    gauges["ram_used_mb"] = host_sample.get("ram_used_mb")
                    gauges["ram_total_mb"] = host_sample.get("ram_total_mb")

                if gauges.get("ram_used_mb") is not None:
                    st["ram_used_mb"] = gauges["ram_used_mb"]
                if gauges.get("ram_total_mb"):
                    st["ram_total_mb"] = gauges["ram_total_mb"]

                # Compute real delta rates (protect against daemon restarts / counter resets)
                prev = self.prev_raw.get(nid)
                self.prev_raw[nid] = (now, counters)
                if prev is None:
                    # Need 2 samples before emitting delta q/s
                    st["latest"] = {
                        "ts": int(now), "hits": 0.0, "miss": 0.0, "total_qps": 0.0,
                        "hit_ratio": round(counters["hits"] / (counters["hits"] + counters["miss"]) * 100.0, 2)
                        if (counters["hits"] + counters["miss"]) > 0 else 0.0,
                        "noerror": 0.0, "nxdomain": 0.0, "servfail": 0.0, "refused": 0.0,
                        "bogus": 0.0, "prefetch": 0.0, "expired": 0.0,
                        "rtt_ms": gauges.get("rtt_ms") or 0.0,
                        "rtt_median_ms": gauges.get("rtt_median_ms") or 0.0,
                        "mem_rrset_mb": gauges.get("mem_rrset_mb") or 0.0,
                        "mem_msg_mb": gauges.get("mem_msg_mb") or 0.0,
                        "cpu_pct": gauges.get("cpu_pct") if gauges.get("cpu_pct") is not None else 0.0,
                        "ram_pct": gauges.get("ram_pct") if gauges.get("ram_pct") is not None else 0.0,
                    }
                    continue

                prev_ts, prev_c = prev
                dt = max(1.0, now - prev_ts)

                def _rate(k: str) -> float:
                    cur_v = float(counters.get(k, 0.0))
                    old_v = float(prev_c.get(k, 0.0))
                    if cur_v < old_v:
                        return 0.0  # counter reset detected
                    return (cur_v - old_v) / dt

                hits_r = _rate("hits")
                miss_r = _rate("miss")
                tot_r = hits_r + miss_r
                ratio = (hits_r / tot_r * 100.0) if tot_r > 0 else (
                    (counters["hits"] / (counters["hits"] + counters["miss"]) * 100.0)
                    if (counters["hits"] + counters["miss"]) > 0 else 0.0
                )

                pt = {
                    "ts": int(now),
                    "hits": round(hits_r, 2),
                    "miss": round(miss_r, 2),
                    "total_qps": round(tot_r, 2),
                    "hit_ratio": round(ratio, 2),
                    "noerror": round(_rate("noerror"), 2),
                    "nxdomain": round(_rate("nxdomain"), 2),
                    "servfail": round(_rate("servfail"), 2),
                    "refused": round(_rate("refused"), 2),
                    "bogus": round(_rate("bogus"), 2),
                    "prefetch": round(_rate("prefetch"), 2),
                    "expired": round(_rate("expired"), 2),
                    "rtt_ms": round(gauges.get("rtt_ms") or 0.0, 2),
                    "rtt_median_ms": round(gauges.get("rtt_median_ms") or 0.0, 2),
                    "mem_rrset_mb": round(gauges.get("mem_rrset_mb") or 0.0, 1),
                    "mem_msg_mb": round(gauges.get("mem_msg_mb") or 0.0, 1),
                    "cpu_pct": round(gauges["cpu_pct"], 1) if gauges.get("cpu_pct") is not None else 0.0,
                    "ram_pct": round(gauges["ram_pct"], 1) if gauges.get("ram_pct") is not None else 0.0,
                }
                st["latest"] = pt
                self.live_ring[nid].append(pt)
                if self.db:
                    self.db.write_dns(nid, pt)

    def _build_series(self, n: dict, range_key: str) -> List[dict]:
        cfg = RANGE_CONFIG.get(range_key, RANGE_CONFIG["24h"])
        now = int(time.time())
        nid = n["id"]

        if n["is_live"] and self.db:
            since = now - cfg["seconds"]
            pts = self.db.query_dns(nid, since, max_points=480)
            if not pts:
                pts = list(self.live_ring[nid])
            dns_keys = (
                "hits", "miss", "total_qps", "hit_ratio", "noerror", "nxdomain",
                "servfail", "refused", "bogus", "prefetch", "expired",
                "rtt_ms", "rtt_median_ms", "mem_rrset_mb", "mem_msg_mb", "cpu_pct", "ram_pct",
            )
            return self._align_series_to_window(pts, now, cfg, dns_keys)

        # Demo mode
        if range_key == "15m":
            return list(self.live_ring[nid])[-180:]
        step = cfg["step"]
        count = max(60, min(260, cfg["seconds"] // step))
        start_ts = now - count * step
        live_pts = list(self.live_ring[nid])
        live_cutoff = live_pts[0]["ts"] if live_pts else now + 1
        pts = []
        for i in range(count):
            ts = start_ts + i * step
            if ts >= live_cutoff and live_pts:
                nearest = min(live_pts, key=lambda p: abs(p["ts"] - ts))
                pts.append({**nearest, "ts": ts})
            else:
                pts.append(self._make_dns_point(n, ts, step_sec=step, update_counters=False))
        return pts

    @staticmethod
    def _align_series_to_window(pts: List[dict], now: int, cfg: dict, keys: Tuple[str, ...]) -> List[dict]:
        """Map samples onto a full [now - range, now] grid; missing/timeout periods become null gaps."""
        window_sec = cfg["seconds"]
        step = max(1, cfg["step"])
        count = max(60, min(240, window_sec // step))
        bucket_sec = window_sec / count
        start_ts = now - window_sec
        max_gap = max(25.0, bucket_sec * 2.0)

        sorted_pts = sorted(pts, key=lambda p: p["ts"]) if pts else []
        n_pts = len(sorted_pts)
        p_idx = 0
        out: List[dict] = []

        for i in range(count):
            bts = int(start_ts + (i + 0.5) * bucket_sec)
            while p_idx + 1 < n_pts and abs(sorted_pts[p_idx + 1]["ts"] - bts) <= abs(sorted_pts[p_idx]["ts"] - bts):
                p_idx += 1
            if n_pts > 0 and abs(sorted_pts[p_idx]["ts"] - bts) <= max_gap:
                row = {**sorted_pts[p_idx], "ts": bts}
                out.append(row)
            else:
                gap_row = {"ts": bts, "gap": True}
                for k in keys:
                    gap_row[k] = None
                out.append(gap_row)
        return out

    def _build_host_series(self, range_key: str) -> List[dict]:
        cfg = RANGE_CONFIG.get(range_key, RANGE_CONFIG["24h"])
        now = int(time.time())
        if self.is_live_mode and self.db:
            pts = self.db.query_host(now - cfg["seconds"], max_points=480)
            if not pts:
                pts = list(self.host_ring)
            host_keys = ("cpu_pct", "load1", "ram_used_mb", "ram_cached_mb", "ram_free_mb", "rx_bps", "tx_bps")
            return self._align_series_to_window(pts, now, cfg, host_keys)

        if range_key == "15m":
            return list(self.host_ring)[-180:]
        step = cfg["step"]
        count = max(60, min(260, cfg["seconds"] // step))
        h = self.latest_host
        pts = []
        start_ts = now - count * step
        for i in range(count):
            ts = start_ts + i * step
            f = _diurnal_factor(ts, 11.3)
            rng = random.Random(int(ts // max(1, step)) * 17 + 91)
            cpu = _clamp(h["cpu_pct"] * (0.45 + 0.65 * f) + rng.uniform(-5.0, 5.5), 2.0, 96.0)
            load1 = max(0.08, h["load1"] * (0.4 + 0.7 * f) + rng.uniform(-0.25, 0.3))
            used = _clamp(h["ram_used_mb"] * (0.86 + 0.18 * f) + rng.uniform(-180, 180), h["ram_total_mb"] * 0.18, h["ram_total_mb"] * 0.90)
            cached = _clamp(h["ram_cached_mb"] * (0.9 + 0.12 * math.sin(ts / 5000.0)), 128, h["ram_total_mb"] - used)
            free = max(0.0, h["ram_total_mb"] - used - cached)
            rx = max(20000.0, max(h["rx_bps"], 450000.0) * f * rng.uniform(0.7, 1.45))
            tx = max(15000.0, max(h["tx_bps"], 320000.0) * f * rng.uniform(0.7, 1.40))
            pts.append({
                "ts": ts, "cpu_pct": round(cpu, 1), "load1": round(load1, 2),
                "ram_used_mb": round(used, 1), "ram_cached_mb": round(cached, 1),
                "ram_free_mb": round(free, 1), "rx_bps": round(rx, 0), "tx_bps": round(tx, 0),
            })
        return pts

    def get_nodes_info(self) -> dict:
        with self.lock:
            out = []
            for n in self.nodes:
                nid = n["id"]
                st = self.node_state[nid]
                out.append({
                    "id": nid,
                    "name": n["name"],
                    "engine": n["engine"],
                    "url": n["url"] or "simulated",
                    "configured_format": n["format"],
                    "detected_format": st.get("detected_format"),
                    "online": st.get("online", False),
                    "mode": st.get("mode", "simulated"),
                    "last_error": st.get("last_error"),
                    "samples_stored": self.db.count_dns(nid) if (self.db and n["is_live"]) else len(self.live_ring[nid]),
                })
            return {
                "config_source": self.config_source,
                "mode": "live" if self.is_live_mode else "simulated",
                "db_path": str(DB_PATH) if self.db else None,
                "poll_interval_sec": POLL_INTERVAL,
                "nodes": out,
            }

    def get_status_json(self) -> dict:
        with self.lock:
            nodes_out = []
            for n in self.nodes:
                nid = n["id"]
                st = self.node_state[nid]
                if n["is_live"]:
                    tot = st.get("totals", {})
                    lat = st.get("latest") or {}
                    hits, miss = tot.get("hits", 0), tot.get("miss", 0)
                    ratio = round(hits / (hits + miss) * 100.0, 2) if (hits + miss) > 0 else 0.0
                    nodes_out.append({
                        "id": nid, "title": n["title"], "source": n["url"],
                        "format": st.get("detected_format", n["format"]),
                        "online": bool(st.get("online")), "mode": "live",
                        "error": st.get("last_error"),
                        "hits": hits, "miss": miss, "hit_ratio_pct": ratio,
                        "servfail": tot.get("servfail", 0), "rtt_ms": lat.get("rtt_ms", 0.0),
                        "uptime_sec": st.get("uptime_sec", 0),
                        "cpu_pct": lat.get("cpu_pct"), "ram_pct": lat.get("ram_pct"),
                        "ram_used_mb": st.get("ram_used_mb"), "ram_total_mb": st.get("ram_total_mb"),
                    })
                else:
                    c = self.node_counters[nid]
                    latest = self.live_ring[nid][-1] if self.live_ring[nid] else {}
                    hits, miss = c["hits"], c["miss"]
                    ratio = round(hits / (hits + miss) * 100.0, 2) if (hits + miss) > 0 else 0.0
                    nodes_out.append({
                        "id": nid, "title": n["title"], "source": "simulated",
                        "format": "simulated", "online": True, "mode": "simulated",
                        "hits": hits, "miss": miss, "hit_ratio_pct": ratio,
                        "servfail": c["servfail"], "rtt_ms": latest.get("rtt_ms", n["base_rtt"]),
                        "uptime_sec": c["uptime_sec"], "cpu_pct": latest.get("cpu_pct", n["base_cpu"]),
                        "ram_pct": latest.get("ram_pct", n["base_ram"]),
                        "ram_used_mb": round(n["ram_total_mb"] * (latest.get("ram_pct", n["base_ram"]) / 100.0)),
                        "ram_total_mb": n["ram_total_mb"],
                    })
            return {
                "updated_epoch": int(time.time()),
                "updated_at": time.strftime("%Y-%m-%d %H:%M:%S %Z"),
                "nodes": nodes_out,
            }

    def get_metrics_payload(self, range_key: str) -> dict:
        if range_key not in RANGE_CONFIG:
            range_key = "24h"
        with self.lock:
            nodes_payload = []
            total_qps = total_hits_qps = total_miss_qps = total_sf_qps = total_bogus_qps = 0.0
            rtt_list = []
            online_count = 0

            for n in self.nodes:
                nid = n["id"]
                st = self.node_state[nid]
                series = self._build_series(n, range_key)
                if n["is_live"]:
                    online = bool(st.get("online"))
                    latest = st.get("latest") or (series[-1] if series else {
                        "ts": int(time.time()), "hits": 0, "miss": 0, "total_qps": 0, "hit_ratio": 0,
                        "noerror": 0, "nxdomain": 0, "servfail": 0, "refused": 0, "bogus": 0,
                        "prefetch": 0, "expired": 0, "rtt_ms": 0, "rtt_median_ms": 0,
                        "mem_rrset_mb": 0, "mem_msg_mb": 0, "cpu_pct": 0, "ram_pct": 0,
                    })
                    totals = st.get("totals", {})
                    qtype = st.get("qtype", {})
                    proto = st.get("protocol", {})
                    dnssec = st.get("dnssec", {"secure": 0, "insecure": 0, "bogus": 0})
                    uptime_sec = st.get("uptime_sec", 0)
                    ram_total = st.get("ram_total_mb", 0)
                    ram_used = st.get("ram_used_mb", 0)
                    fmt = st.get("detected_format", n["format"])
                else:
                    online = True
                    c = self.node_counters[nid]
                    latest = series[-1] if series else {}
                    totals = {k: c[k] for k in ("hits", "miss", "noerror", "nxdomain", "servfail", "refused", "bogus", "prefetch", "expired")}
                    tq = max(1, c["hits"] + c["miss"])
                    qtype = {
                        "A": int(tq * 0.44), "AAAA": int(tq * 0.27), "HTTPS": int(tq * 0.13),
                        "TXT": int(tq * 0.05), "PTR": int(tq * 0.04), "MX": int(tq * 0.025),
                        "SRV": int(tq * 0.015), "OTHER": int(tq * 0.03),
                    }
                    proto = {"udp": int(tq * 0.935), "tcp": int(tq * 0.065), "ipv6": int(tq * 0.29)}
                    dnssec = {"secure": int(tq * 0.41), "insecure": int(tq * 0.588), "bogus": c["bogus"]}
                    uptime_sec = c["uptime_sec"]
                    ram_total = n["ram_total_mb"]
                    ram_used = round(ram_total * (latest.get("ram_pct", 0.0) / 100.0))
                    fmt = "simulated"

                if online:
                    online_count += 1
                    total_qps += latest.get("total_qps", 0.0)
                    total_hits_qps += latest.get("hits", 0.0)
                    total_miss_qps += latest.get("miss", 0.0)
                    total_sf_qps += latest.get("servfail", 0.0)
                    total_bogus_qps += latest.get("bogus", 0.0)
                    if latest.get("rtt_ms", 0.0) > 0:
                        rtt_list.append(latest["rtt_ms"])

                nodes_payload.append({
                    "id": nid,
                    "name": n["name"],
                    "title": n["title"],
                    "engine": n["engine"],
                    "os": n["os"],
                    "role": n["role"],
                    "source": n["url"] or "simulated",
                    "format": fmt,
                    "online": online,
                    "mode": "live" if n["is_live"] else "simulated",
                    "last_error": st.get("last_error"),
                    "uptime_sec": uptime_sec,
                    "ram_total_mb": ram_total,
                    "ram_used_mb": ram_used,
                    "totals": totals,
                    "latest": latest,
                    "qtype": qtype,
                    "protocol": proto,
                    "dnssec": dnssec,
                    "series": series,
                })

            cluster_hit_ratio = (total_hits_qps / total_qps * 100.0) if total_qps > 0 else 0.0
            return {
                "updated_epoch": int(time.time()),
                "updated_at": time.strftime("%Y-%m-%d %H:%M:%S %Z"),
                "range": range_key,
                "range_label": RANGE_CONFIG[range_key]["label"],
                "data_mode": "live" if self.is_live_mode else "simulated",
                "config_source": self.config_source,
                "cluster": {
                    "nodes_online": online_count,
                    "nodes_total": len(self.nodes),
                    "total_qps": round(total_qps, 1),
                    "hits_qps": round(total_hits_qps, 1),
                    "miss_qps": round(total_miss_qps, 1),
                    "hit_ratio_pct": round(cluster_hit_ratio, 2),
                    "avg_rtt_ms": round(sum(rtt_list) / len(rtt_list), 2) if rtt_list else 0.0,
                    "servfail_qps": round(total_sf_qps, 2),
                    "bogus_qps": round(total_bogus_qps, 2),
                },
                "host": {
                    "latest": self.latest_host,
                    "series": self._build_host_series(range_key),
                },
                "nodes": nodes_payload,
            }

    def get_ddos_inputs(self) -> Tuple[List[dict], dict]:
        with self.lock:
            nodes_latest = []
            for n in self.nodes:
                nid = n["id"]
                if n["is_live"]:
                    st = self.node_state[nid]
                    nodes_latest.append({
                        "id": nid,
                        "name": n["name"],
                        "online": bool(st.get("online")),
                        "latest": st.get("latest") or {},
                    })
                else:
                    ring = self.live_ring.get(nid)
                    lat = ring[-1] if ring else {}
                    nodes_latest.append({
                        "id": nid,
                        "name": n["name"],
                        "online": True,
                        "latest": lat,
                    })
            return nodes_latest, dict(self.latest_host)


STORE = MonitoringStore()
TOP = TopCollector(is_live_mode=STORE.is_live_mode)
DDOS = DDoSDetector(is_live_mode=STORE.is_live_mode)
WEBUZO = WebuzoMonitor()
DDOS.evaluate(*STORE.get_ddos_inputs())


def _bg_loop():
    while True:
        time.sleep(POLL_INTERVAL)
        try:
            STORE.tick()
            DDOS.evaluate(*STORE.get_ddos_inputs())
        except Exception as exc:
            print(f"[warn] collector tick failed: {exc}", file=sys.stderr, flush=True)


class DashboardHandler(BaseHTTPRequestHandler):
    def log_message(self, fmt, *args):
        if args and str(args[1]).startswith(("4", "5")):
            sys.stderr.write(f"[dashboard] {self.address_string()} - {fmt % args}\n")

    def _send_bytes(self, code: int, content_type: str, data: bytes):
        self.send_response(code)
        self.send_header("Content-Type", content_type)
        self.send_header("Content-Length", str(len(data)))
        self.send_header("Cache-Control", "no-store")
        self.end_headers()
        self.wfile.write(data)

    def _send_json(self, code: int, obj: dict):
        self._send_bytes(code, "application/json; charset=utf-8", json.dumps(obj).encode("utf-8"))

    def do_GET(self):
        parsed = urlparse(self.path)
        path = parsed.path

        if path in ("/", "/index.html"):
            html_file = BASE_DIR / "index.html"
            if html_file.exists():
                self._send_bytes(200, "text/html; charset=utf-8", html_file.read_bytes())
                return
            self._send_json(404, {"error": "index.html not found"})
            return

        if path == "/classic":
            if CLASSIC_HTML.exists():
                self._send_bytes(200, "text/html; charset=utf-8", CLASSIC_HTML.read_bytes())
                return
            self._send_json(404, {"error": "classic index.html not found"})
            return

        if path in ("/status.json", "/api/status"):
            self._send_json(200, STORE.get_status_json())
            return

        if path == "/api/nodes":
            self._send_json(200, STORE.get_nodes_info())
            return

        if path == "/api/top":
            qs = parse_qs(parsed.query)
            if qs.get("clear", ["0"])[0] == "1":
                self._send_json(200, TOP.clear())
                return
            do_refresh = qs.get("refresh", ["0"])[0] == "1"
            trace_only = qs.get("trace", ["0"])[0] == "1"
            resolve_dns = qs.get("resolve", ["0"])[0] == "1"
            q_filter = qs.get("q", [""])[0]
            try:
                g_limit = int(qs.get("limit", ["60"])[0])
            except ValueError:
                g_limit = 60
            try:
                t_limit = int(qs.get("top", ["20"])[0])
            except ValueError:
                t_limit = 20
            if do_refresh or trace_only:
                self._send_json(200, TOP.capture_now(q_filter, g_limit, t_limit, trace_only=trace_only, resolve=resolve_dns))
            else:
                self._send_json(200, TOP.get())
            return

        if path == "/api/metrics":
            qs = parse_qs(parsed.query)
            range_key = qs.get("range", ["24h"])[0]
            payload = STORE.get_metrics_payload(range_key)
            ddos_snap = DDOS.get_payload(refresh_blocks=False)
            payload["ddos"] = {
                "status": ddos_snap["status"],
                "active_alerts": len(ddos_snap["active_alerts"]),
                "ema_qps": ddos_snap["baseline"]["ema_qps"],
            }
            self._send_json(200, payload)
            return

        if path == "/api/ddos":
            qs = parse_qs(parsed.query)
            refresh_blocks = qs.get("refresh_blocks", ["0"])[0] == "1"
            self._send_json(200, DDOS.get_payload(refresh_blocks=refresh_blocks))
            return

        if path == "/api/webuzo":
            qs = parse_qs(parsed.query)
            force_refresh = qs.get("refresh", ["0"])[0] == "1"
            self._send_json(200, WEBUZO.get_payload(force_refresh=force_refresh))
            return

        if path == "/api/hub":
            self._send_json(200, get_hub_payload())
            return

        if path == "/health":
            self._send_json(200, {
                "status": "ok",
                "mode": "live" if STORE.is_live_mode else "simulated",
                "config_source": STORE.config_source,
                "uptime_sec": int(time.time() - START_TIME),
            })
            return

        self._send_json(404, {"error": "not found", "path": path})


def main():
    t = threading.Thread(target=_bg_loop, daemon=True)
    t.start()
    server = ThreadingHTTPServer((HOST, PORT), DashboardHandler)
    mode_lbl = f"LIVE ({STORE.config_source}, db={DB_PATH.name})" if STORE.is_live_mode else "DEMO SIMULATED (copy nodes.example.json -> nodes.json for live)"
    print(f"[dns-monitoring-dashboard] Running at http://{HOST}:{PORT} (classic: /classic)", flush=True)
    print(f"[dns-monitoring-dashboard] Mode: {mode_lbl} | Nodes: {len(STORE.nodes)} | Poll: {POLL_INTERVAL}s", flush=True)
    try:
        server.serve_forever()
    except KeyboardInterrupt:
        pass
    finally:
        server.server_close()


if __name__ == "__main__":
    main()
