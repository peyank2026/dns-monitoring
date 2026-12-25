#!/usr/bin/env python3
"""
On-demand DNS Client/Domain collector ("tcpdump-style") using the local
`dnsdist` in-memory ring buffer via `dnsdist -c -e ...` (zero disk I/O).

By default (`DNSDIST_TOP_ENABLED=on_demand`), NO background polling runs:
`dnsdist -c` is invoked ONLY when the user clicks "Capture Now" or enables
"Start Live Trace" on the Clients & Domains tab.
"""

from concurrent.futures import ThreadPoolExecutor, wait as futures_wait
import os
import random
import re
import shlex
import socket
import subprocess
import threading
import time
from typing import Dict, List, Optional, Tuple

DNSDIST_CLI = os.environ.get("DNSDIST_CLI", "dnsdist").strip() or "dnsdist"
DNSDIST_CONF = os.environ.get("DNSDIST_CONF", "").strip()
DNSDIST_TOP_LIMIT = max(5, min(100, int(os.environ.get("DNSDIST_TOP_LIMIT", "20"))))
DNSDIST_GREP_LIMIT = max(10, min(200, int(os.environ.get("DNSDIST_GREP_LIMIT", "60"))))
DNSDIST_TOP_INTERVAL = max(5, int(os.environ.get("DNSDIST_TOP_INTERVAL", "15")))
DNSDIST_TOP_TIMEOUT = float(os.environ.get("DNSDIST_TOP_TIMEOUT", "4.0"))

_DNS_CACHE: Dict[str, Tuple[float, str]] = {}
_DNS_CACHE_LOCK = threading.Lock()
_DNS_CACHE_TTL = 300.0


def _cache_get(key: str) -> Optional[str]:
    now = time.time()
    with _DNS_CACHE_LOCK:
        entry = _DNS_CACHE.get(key)
        if entry and entry[0] > now:
            return entry[1]
    return None


def _cache_set(key: str, val: str):
    now = time.time()
    with _DNS_CACHE_LOCK:
        if len(_DNS_CACHE) > 2000:
            _DNS_CACHE.clear()
        _DNS_CACHE[key] = (now + _DNS_CACHE_TTL, val)


def _resolve_ptr(ip: str) -> str:
    clean = _strip_port(ip)
    ck = f"ptr:{clean}"
    cached = _cache_get(ck)
    if cached is not None:
        return cached
    try:
        host, _, _ = socket.gethostbyaddr(clean)
        res = host.rstrip(".")
    except Exception:
        res = ""
    _cache_set(ck, res)
    return res


def _resolve_domain_ips(domain: str) -> str:
    clean = domain.strip().rstrip(".")
    if not clean or clean == "-" or clean.endswith(".arpa"):
        return ""
    ck = f"dom:{clean}"
    cached = _cache_get(ck)
    if cached is not None:
        return cached
    try:
        infos = socket.getaddrinfo(clean, None, proto=socket.IPPROTO_TCP)
        ips: List[str] = []
        for info in infos:
            addr = info[4][0]
            if addr not in ips:
                ips.append(addr)
            if len(ips) >= 2:
                break
        res = ", ".join(ips)
    except Exception:
        res = ""
    _cache_set(ck, res)
    return res


def _enrich_dns_resolutions(snap: dict):
    """Best-effort parallel PTR (for client IPs) and A/AAAA (for domains), capped at 1.5s."""
    tasks = []
    with ThreadPoolExecutor(max_workers=8) as pool:
        for row in snap.get("top_clients", []):
            ip = row.get("key", "")
            if ip:
                tasks.append((row, pool.submit(_resolve_ptr, ip)))
        for list_key in ("top_queries", "top_nxdomain", "top_servfail"):
            for row in snap.get(list_key, []):
                dom = row.get("key", "")
                if dom:
                    tasks.append((row, pool.submit(_resolve_domain_ips, dom)))
        if not tasks:
            return
        futures_wait([f for _, f in tasks], timeout=1.5)
        for row, fut in tasks:
            if fut.done() and not fut.cancelled():
                try:
                    val = fut.result()
                    if val:
                        row["resolved"] = val
                except Exception:
                    pass
DNSDIST_TOP_ENABLED = os.environ.get("DNSDIST_TOP_ENABLED", "on_demand").strip().lower()

_TOP_LINE_RE = re.compile(r'^\s*(\d+)\s+(\S+)\s+(\d+)\s+([\d.]+)%?\s*$')
_GREP_HEADER_RE = re.compile(r'^Time\s+Client', re.IGNORECASE)
_SAFE_FILTER_RE = re.compile(r'^[a-zA-Z0-9.:/_-]+$')
_RCODE_MAP = (
    ("No Error", "NOERROR"),
    ("Non-Existent Domain", "NXDOMAIN"),
    ("Server Failure", "SERVFAIL"),
    ("Query Refused", "REFUSED"),
    ("Format Error", "FORMERR"),
)


def sanitize_grep_filter(raw: str) -> str:
    """Strict allowlist so user filter can never inject Lua/shell code."""
    s = (raw or "").strip()[:80]
    if not s:
        return ""
    if not _SAFE_FILTER_RE.match(s):
        return ""
    return s


def parse_dnsdist_top(text: str) -> Tuple[List[dict], Optional[dict]]:
    """Parse output of dnsdist console `topClients(N)` / `topQueries(N)` / `topResponses(...)`."""
    items: List[dict] = []
    rest: Optional[dict] = None
    for line in text.splitlines():
        m = _TOP_LINE_RE.match(line)
        if not m:
            continue
        rank = int(m.group(1))
        key = m.group(2)
        count = int(m.group(3))
        pct = float(m.group(4))
        entry = {"rank": rank, "key": key, "count": count, "pct": round(pct, 1)}
        if key.lower() == "rest":
            rest = entry
        else:
            items.append(entry)
    return items, rest


def _strip_port(addr: str) -> str:
    s = addr.strip()
    if s.startswith("[") and "]" in s:
        return s[1 : s.index("]")]
    if s.count(":") == 1:
        return s.rsplit(":", 1)[0]
    return s


def _normalize_rcode(raw_tail: str) -> str:
    low = raw_tail.lower()
    for phrase, code in _RCODE_MAP:
        if phrase.lower() in low:
            return code
    for code in ("NOERROR", "NXDOMAIN", "SERVFAIL", "REFUSED", "FORMERR"):
        if code.lower() in low:
            return code
    return raw_tail.strip()[:24] or "UNKNOWN"


def parse_dnsdist_grepq(text: str, limit: int = 60) -> List[dict]:
    """Parse output of `grepq(filter, N)` from dnsdist console."""
    rows: List[dict] = []
    for raw in text.splitlines():
        line = raw.strip()
        if not line or _GREP_HEADER_RE.match(line):
            continue
        parts = line.split()
        if len(parts) < 6:
            continue
        age = parts[0]
        if not re.match(r'^-?\d+(?:\.\d+)?$', age):
            continue
        client = parts[1]
        idx = 2
        server = ""
        if idx < len(parts) and (":" in parts[idx] or parts[idx] in ("cache", "-")):
            if idx + 1 < len(parts) and parts[idx + 1].isdigit():
                server = parts[idx]
                idx += 1
        if idx + 2 >= len(parts):
            continue
        if not (parts[idx].isdigit() or parts[idx] == "-"):
            continue
        qname = parts[idx + 1]
        qtype = parts[idx + 2]
        idx += 3
        latency_ms: Optional[float] = None
        if idx < len(parts):
            try:
                latency_ms = round(float(parts[idx]), 2)
                idx += 1
            except ValueError:
                latency_ms = None
        tail = " ".join(parts[idx:])
        rcode = _normalize_rcode(tail)
        rows.append({
            "age": f"{age}s",
            "client": client,
            "client_ip": _strip_port(client),
            "server": server or "packet-cache",
            "qname": qname,
            "qtype": qtype,
            "latency_ms": latency_ms,
            "rcode": rcode,
        })
        if len(rows) >= limit:
            break
    return rows


def _run_dnsdist_cmd(expr: str) -> Tuple[Optional[str], Optional[str]]:
    cmd = shlex.split(DNSDIST_CLI) + ["-c"]
    if DNSDIST_CONF:
        cmd.extend(["-C", DNSDIST_CONF])
    cmd.extend(["-e", expr])
    try:
        res = subprocess.run(
            cmd,
            capture_output=True,
            text=True,
            timeout=DNSDIST_TOP_TIMEOUT,
            check=True,
        )
        return res.stdout, None
    except FileNotFoundError:
        return None, f"binary not found: {cmd[0]}"
    except subprocess.TimeoutExpired:
        return None, "dnsdist console timed out"
    except subprocess.CalledProcessError as exc:
        detail = (exc.stderr or exc.stdout or str(exc)).strip().splitlines()
        return None, (detail[0] if detail else str(exc))[:160]
    except Exception as exc:
        return None, str(exc)[:160]


def _make_simulated_top(query_filter: str = "", grep_limit: int = 60, top_limit: int = 20) -> dict:
    rng = random.Random(int(time.time() * 2))
    clients = [
        ("10.10.20.14", 18420), ("10.10.20.22", 14210), ("10.10.21.5", 11850),
        ("10.10.22.88", 9430), ("10.10.23.12", 7890), ("10.10.24.41", 6540),
        ("10.10.25.19", 5120), ("10.10.26.77", 4380), ("10.10.27.3", 3290),
    ]
    domains = [
        ("www.google.com.", 12400), ("youtubei.googleapis.com.", 9850),
        ("graph.instagram.com.", 8320), ("api.whatsapp.net.", 7410),
        ("dns.msftncsi.com.", 6230), ("static.xx.fbcdn.net.", 4690),
        ("api.tiktokv.com.", 4210), ("cdn.shopee.co.id.", 2890),
    ]
    nxd = [
        ("ads.doubleclick.example.", 2180), ("tracker.metrics.local.", 1740),
        ("telemetry.badhost.test.", 1290), ("blocked.gambling.test.", 520),
    ]
    sf = [
        ("broken-dnssec.example.", 310), ("timeout.upstream.test.", 185),
    ]

    def _fmt_list(pairs):
        jittered = [(k, max(10, int(v * rng.uniform(0.92, 1.08)))) for k, v in pairs]
        jittered.sort(key=lambda x: x[1], reverse=True)
        total = sum(v for _, v in jittered) or 1
        return [
            {"rank": i + 1, "key": k, "count": v, "pct": round(v / total * 100.0, 1)}
            for i, (k, v) in enumerate(jittered[:top_limit])
        ]

    qtypes = ["A", "AAAA", "HTTPS", "PTR", "TXT"]
    recent = []
    for i in range(min(grep_limit, 40)):
        cip = rng.choice([c[0] for c in clients])
        roll = rng.random()
        if roll < 0.78:
            dom = rng.choice([d[0] for d in domains])
            rc = "NOERROR"
            srv = "packet-cache" if rng.random() < 0.8 else "127.0.0.1:53"
            lat = round(rng.uniform(0.3, 2.2) if srv == "packet-cache" else rng.uniform(12.0, 48.0), 2)
        elif roll < 0.94:
            dom = rng.choice([d[0] for d in nxd])
            rc = "NXDOMAIN"
            srv = "127.0.0.1:53"
            lat = round(rng.uniform(1.5, 22.0), 2)
        else:
            dom = rng.choice([d[0] for d in sf])
            rc = "SERVFAIL"
            srv = "127.0.0.1:53"
            lat = round(rng.uniform(120.0, 850.0), 2)
        recent.append({
            "age": f"-{round(i * 0.4 + rng.uniform(0.05, 0.35), 1)}s",
            "client": f"{cip}:{rng.randint(32000, 64000)}",
            "client_ip": cip,
            "server": srv,
            "qname": dom,
            "qtype": rng.choice(qtypes),
            "latency_ms": lat,
            "rcode": rc,
        })

    if query_filter:
        low = query_filter.lower()
        recent = [r for r in recent if low in r["client_ip"].lower() or low in r["qname"].lower() or low in r["rcode"].lower()]

    return {
        "updated_epoch": int(time.time()),
        "updated_at": time.strftime("%Y-%m-%d %H:%M:%S %Z"),
        "source": "simulated",
        "mode": DNSDIST_TOP_ENABLED,
        "captured": True,
        "available": True,
        "error": None,
        "filter": query_filter,
        "top_clients": _fmt_list(clients),
        "top_clients_rest": None,
        "top_queries": _fmt_list(domains),
        "top_queries_rest": None,
        "top_nxdomain": _fmt_list(nxd),
        "top_servfail": _fmt_list(sf),
        "recent_queries": recent,
    }


class TopCollector:
    """
    On-demand tcpdump-style collector for dnsdist ring buffer.
    Default mode `on_demand` does NOT poll in the background.
    """

    def __init__(self, is_live_mode: bool):
        self.is_live_mode = is_live_mode
        self.mode = DNSDIST_TOP_ENABLED if DNSDIST_TOP_ENABLED in ("on_demand", "auto", "0", "false", "no", "off") else "on_demand"
        self.enabled = self.mode not in ("0", "false", "no", "off")
        self.lock = threading.Lock()
        self.capture_lock = threading.Lock()
        self.last_capture_ts = 0.0
        self.data: dict = {
            "updated_epoch": 0,
            "updated_at": "-",
            "source": "dnsdist-console" if is_live_mode else "simulated",
            "mode": self.mode,
            "captured": False,
            "available": self.enabled,
            "error": None if self.enabled else "Disabled via DNSDIST_TOP_ENABLED=0",
            "filter": "",
            "top_clients": [],
            "top_clients_rest": None,
            "top_queries": [],
            "top_queries_rest": None,
            "top_nxdomain": [],
            "top_servfail": [],
            "recent_queries": [],
        }
        if self.enabled and self.mode == "auto":
            threading.Thread(target=self._auto_loop, daemon=True).start()

    def _poll_live(self, query_filter: str = "", grep_limit: int = DNSDIST_GREP_LIMIT, top_limit: int = DNSDIST_TOP_LIMIT, include_tops: bool = True) -> dict:
        safe_filter = sanitize_grep_filter(query_filter)
        t_lim = max(5, min(100, int(top_limit or DNSDIST_TOP_LIMIT)))
        g_lim = max(10, min(200, int(grep_limit or DNSDIST_GREP_LIMIT)))

        if include_tops:
            out_c, err_c = _run_dnsdist_cmd(f"topClients({t_lim})")
            if err_c or out_c is None:
                return {
                    "updated_epoch": int(time.time()),
                    "updated_at": time.strftime("%Y-%m-%d %H:%M:%S %Z"),
                    "source": "dnsdist-console",
                    "mode": self.mode,
                    "captured": True,
                    "available": False,
                    "error": err_c or "dnsdist console returned empty output",
                    "filter": safe_filter,
                    "top_clients": [],
                    "top_clients_rest": None,
                    "top_queries": [],
                    "top_queries_rest": None,
                    "top_nxdomain": [],
                    "top_servfail": [],
                    "recent_queries": [],
                }
            top_clients, rest_c = parse_dnsdist_top(out_c)
            out_q, _ = _run_dnsdist_cmd(f"topQueries({t_lim})")
            top_queries, rest_q = parse_dnsdist_top(out_q or "")
            out_nx, _ = _run_dnsdist_cmd(f"topResponses({t_lim}, DNSRCode.NXDOMAIN)")
            top_nx, _ = parse_dnsdist_top(out_nx or "")
            out_sf, _ = _run_dnsdist_cmd(f"topResponses({t_lim}, DNSRCode.SERVFAIL)")
            top_sf, _ = parse_dnsdist_top(out_sf or "")
        else:
            with self.lock:
                top_clients = self.data.get("top_clients", [])
                rest_c = self.data.get("top_clients_rest")
                top_queries = self.data.get("top_queries", [])
                rest_q = self.data.get("top_queries_rest")
                top_nx = self.data.get("top_nxdomain", [])
                top_sf = self.data.get("top_servfail", [])

        # `grepq` runs with safe allowlisted filter directly inside dnsdist ring buffer
        grep_expr = f'grepq("{safe_filter}", {g_lim})'
        out_grep, err_g = _run_dnsdist_cmd(grep_expr)
        if not include_tops and err_g:
            return {
                "updated_epoch": int(time.time()),
                "updated_at": time.strftime("%Y-%m-%d %H:%M:%S %Z"),
                "source": "dnsdist-console",
                "mode": self.mode,
                "captured": True,
                "available": False,
                "error": err_g,
                "filter": safe_filter,
                "top_clients": top_clients,
                "top_clients_rest": rest_c,
                "top_queries": top_queries,
                "top_queries_rest": rest_q,
                "top_nxdomain": top_nx,
                "top_servfail": top_sf,
                "recent_queries": [],
            }
        recent = parse_dnsdist_grepq(out_grep or "", limit=g_lim)

        return {
            "updated_epoch": int(time.time()),
            "updated_at": time.strftime("%Y-%m-%d %H:%M:%S %Z"),
            "source": "dnsdist-console",
            "mode": self.mode,
            "captured": True,
            "available": True,
            "error": None,
            "filter": safe_filter,
            "top_clients": top_clients,
            "top_clients_rest": rest_c,
            "top_queries": top_queries,
            "top_queries_rest": rest_q,
            "top_nxdomain": top_nx,
            "top_servfail": top_sf,
            "recent_queries": recent,
        }

    def capture_now(self, query_filter: str = "", grep_limit: int = DNSDIST_GREP_LIMIT, top_limit: int = DNSDIST_TOP_LIMIT, trace_only: bool = False, resolve: bool = False) -> dict:
        if not self.enabled:
            return self.get()
        # Prevent overlapping subprocess bursts (1s minimum cooldown)
        with self.capture_lock:
            now = time.time()
            if now - self.last_capture_ts < 0.8 and self.data.get("captured") and not query_filter:
                return self.get()
            snap = (
                self._poll_live(query_filter, grep_limit, top_limit, include_tops=not trace_only)
                if self.is_live_mode
                else _make_simulated_top(sanitize_grep_filter(query_filter), grep_limit, top_limit)
            )
            if resolve and not trace_only and snap.get("available"):
                _enrich_dns_resolutions(snap)
            self.last_capture_ts = time.time()
            with self.lock:
                self.data = snap
            return dict(snap)

    def clear(self) -> dict:
        with self.lock:
            self.data = {
                "updated_epoch": 0,
                "updated_at": "-",
                "source": "dnsdist-console" if self.is_live_mode else "simulated",
                "mode": self.mode,
                "captured": False,
                "available": self.enabled,
                "error": None if self.enabled else "Disabled via DNSDIST_TOP_ENABLED=0",
                "filter": "",
                "top_clients": [],
                "top_clients_rest": None,
                "top_queries": [],
                "top_queries_rest": None,
                "top_nxdomain": [],
                "top_servfail": [],
                "recent_queries": [],
            }
            return dict(self.data)

    def _auto_loop(self):
        while True:
            try:
                self.capture_now()
            except Exception as exc:
                with self.lock:
                    self.data = {
                        **self.data,
                        "updated_epoch": int(time.time()),
                        "updated_at": time.strftime("%Y-%m-%d %H:%M:%S %Z"),
                        "available": False,
                        "error": str(exc)[:160],
                    }
            time.sleep(DNSDIST_TOP_INTERVAL)

    def get(self) -> dict:
        with self.lock:
            return dict(self.data)
