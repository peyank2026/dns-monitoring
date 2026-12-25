#!/usr/bin/env python3
"""
Collects Top Client IPs ("dari IP mana"), Top Queried Domains ("kemana saja"),
Top NXDOMAIN/SERVFAIL, and Recent Queries (IP -> Domain -> RCODE) directly from
the local `dnsdist` in-memory ring buffer via `dnsdist -c -e ...` (zero disk I/O).

When running in DEMO mode (no nodes.json / no dnsdist binary), provides clearly
labeled simulated analytics so the UI can be previewed locally.
When running in LIVE mode, NEVER falls back to simulated data: reports honest
`available: false` with the exact error if `dnsdist -c` is not configured.
"""

import os
import random
import re
import shlex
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
DNSDIST_TOP_ENABLED = os.environ.get("DNSDIST_TOP_ENABLED", "auto").strip().lower()

_TOP_LINE_RE = re.compile(r'^\s*(\d+)\s+(\S+)\s+(\d+)\s+([\d.]+)%?\s*$')
_GREP_HEADER_RE = re.compile(r'^Time\s+Client', re.IGNORECASE)
_RCODE_MAP = (
    ("No Error", "NOERROR"),
    ("Non-Existent Domain", "NXDOMAIN"),
    ("Server Failure", "SERVFAIL"),
    ("Query Refused", "REFUSED"),
    ("Format Error", "FORMERR"),
)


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
    """Extract IP from IPv4:port or [IPv6]:port."""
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
    """
    Parse output of `grepq("", N)` from dnsdist console.
    Handles lines with or without a backend `Server` column.
    """
    rows: List[dict] = []
    for raw in text.splitlines():
        line = raw.strip()
        if not line or _GREP_HEADER_RE.match(line):
            continue
        parts = line.split()
        # Minimum format: Time Client ID Name Type Lat. [Flags...] Rcode...
        if len(parts) < 6:
            continue
        age = parts[0]
        if not re.match(r'^-?\d+(?:\.\d+)?$', age):
            continue
        client = parts[1]
        idx = 2
        server = ""
        # Optional backend Server column (contains ':' or is IP before numeric query ID)
        if idx < len(parts) and (":" in parts[idx] or parts[idx] in ("cache", "-")):
            # Make sure next token is numeric ID
            if idx + 1 < len(parts) and parts[idx + 1].isdigit():
                server = parts[idx]
                idx += 1
        if idx + 2 >= len(parts):
            continue
        # parts[idx] is query ID (digits or '-')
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
        # Remove short flag tokens like TC RD AA from start of tail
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
    """Run a single read-only Lua expression via `dnsdist -c -e`."""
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


def _make_simulated_top() -> dict:
    """Realistic demo data for local preview when dnsdist is not present."""
    rng = random.Random(int(time.time() // 15))
    clients = [
        ("10.10.20.14", 18420), ("10.10.20.22", 14210), ("10.10.21.5", 11850),
        ("10.10.22.88", 9430), ("10.10.23.12", 7890), ("10.10.24.41", 6540),
        ("10.10.25.19", 5120), ("10.10.26.77", 4380), ("10.10.27.3", 3290),
        ("10.10.28.65", 2410), ("10.10.29.10", 1980), ("10.10.30.99", 1540),
    ]
    domains = [
        ("www.google.com.", 12400), ("youtubei.googleapis.com.", 9850),
        ("graph.instagram.com.", 8320), ("api.whatsapp.net.", 7410),
        ("dns.msftncsi.com.", 6230), ("cloudflare-dns.com.", 5180),
        ("static.xx.fbcdn.net.", 4690), ("api.tiktokv.com.", 4210),
        ("clients4.google.com.", 3820), ("connectivitycheck.gstatic.com.", 3410),
        ("cdn.shopee.co.id.", 2890), ("tokopedia.com.", 2450),
    ]
    nxd = [
        ("ads.doubleclick.example.", 2180), ("tracker.metrics.local.", 1740),
        ("telemetry.badhost.test.", 1290), ("wpad.localdomain.", 980),
        ("nonexistent.internal.", 640), ("blocked.gambling.test.", 520),
    ]
    sf = [
        ("broken-dnssec.example.", 310), ("timeout.upstream.test.", 185),
        ("ns-down.partner.id.", 94), ("lame-delegation.example.", 52),
    ]

    def _fmt_list(pairs):
        jittered = [(k, max(10, int(v * rng.uniform(0.92, 1.08)))) for k, v in pairs]
        jittered.sort(key=lambda x: x[1], reverse=True)
        total = sum(v for _, v in jittered) or 1
        return [
            {"rank": i + 1, "key": k, "count": v, "pct": round(v / total * 100.0, 1)}
            for i, (k, v) in enumerate(jittered)
        ]

    top_clients = _fmt_list(clients)
    top_queries = _fmt_list(domains)
    top_nxdomain = _fmt_list(nxd)
    top_servfail = _fmt_list(sf)

    qtypes = ["A", "AAAA", "HTTPS", "PTR", "TXT"]
    recent = []
    for i in range(30):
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

    return {
        "updated_epoch": int(time.time()),
        "updated_at": time.strftime("%Y-%m-%d %H:%M:%S %Z"),
        "source": "simulated",
        "available": True,
        "error": None,
        "top_clients": top_clients,
        "top_clients_rest": None,
        "top_queries": top_queries,
        "top_queries_rest": None,
        "top_nxdomain": top_nxdomain,
        "top_servfail": top_servfail,
        "recent_queries": recent,
    }


class TopCollector:
    """Polls dnsdist in-memory ring buffer periodically without blocking HTTP requests."""

    def __init__(self, is_live_mode: bool):
        self.is_live_mode = is_live_mode
        self.lock = threading.Lock()
        self.enabled = DNSDIST_TOP_ENABLED not in ("0", "false", "no", "off")
        self.data: dict = (
            {
                "updated_epoch": int(time.time()),
                "updated_at": time.strftime("%Y-%m-%d %H:%M:%S %Z"),
                "source": "unavailable" if not self.enabled else "dnsdist-console",
                "available": False,
                "error": "Disabled via DNSDIST_TOP_ENABLED=0" if not self.enabled else "Waiting for first dnsdist ring buffer poll...",
                "top_clients": [],
                "top_clients_rest": None,
                "top_queries": [],
                "top_queries_rest": None,
                "top_nxdomain": [],
                "top_servfail": [],
                "recent_queries": [],
            }
            if is_live_mode
            else _make_simulated_top()
        )
        if self.enabled:
            threading.Thread(target=self._loop, daemon=True).start()

    def _poll_live(self) -> dict:
        out_c, err_c = _run_dnsdist_cmd(f"topClients({DNSDIST_TOP_LIMIT})")
        if err_c or out_c is None:
            return {
                "updated_epoch": int(time.time()),
                "updated_at": time.strftime("%Y-%m-%d %H:%M:%S %Z"),
                "source": "dnsdist-console",
                "available": False,
                "error": err_c or "dnsdist console returned empty output",
                "top_clients": [],
                "top_clients_rest": None,
                "top_queries": [],
                "top_queries_rest": None,
                "top_nxdomain": [],
                "top_servfail": [],
                "recent_queries": [],
            }

        top_clients, rest_c = parse_dnsdist_top(out_c)
        out_q, _ = _run_dnsdist_cmd(f"topQueries({DNSDIST_TOP_LIMIT})")
        top_queries, rest_q = parse_dnsdist_top(out_q or "")

        out_nx, _ = _run_dnsdist_cmd(f"topResponses({DNSDIST_TOP_LIMIT}, DNSRCode.NXDOMAIN)")
        top_nx, _ = parse_dnsdist_top(out_nx or "")

        out_sf, _ = _run_dnsdist_cmd(f"topResponses({DNSDIST_TOP_LIMIT}, DNSRCode.SERVFAIL)")
        top_sf, _ = parse_dnsdist_top(out_sf or "")

        out_grep, _ = _run_dnsdist_cmd(f'grepq("", {DNSDIST_GREP_LIMIT})')
        recent = parse_dnsdist_grepq(out_grep or "", limit=DNSDIST_GREP_LIMIT)

        return {
            "updated_epoch": int(time.time()),
            "updated_at": time.strftime("%Y-%m-%d %H:%M:%S %Z"),
            "source": "dnsdist-console",
            "available": True,
            "error": None,
            "top_clients": top_clients,
            "top_clients_rest": rest_c,
            "top_queries": top_queries,
            "top_queries_rest": rest_q,
            "top_nxdomain": top_nx,
            "top_servfail": top_sf,
            "recent_queries": recent,
        }

    def _loop(self):
        while True:
            try:
                snap = self._poll_live() if self.is_live_mode else _make_simulated_top()
                with self.lock:
                    self.data = snap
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
