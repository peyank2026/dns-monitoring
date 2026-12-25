#!/usr/bin/env python3
"""
Lightweight HTTP JSON agent for BIND9 DNS monitoring (stdlib only).
Reads BIND9 statistics-channels (JSON v1 preferred, XML v3 fallback) and
exports a unified schema matching unbound-agent.py.
"""

import hmac
import json
import os
import subprocess
import sys
import time
import urllib.error
import urllib.request
import xml.etree.ElementTree as ET
from datetime import datetime, timezone
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from urllib.parse import parse_qs, urlparse

BIND_HOST = os.environ.get("DNS_AGENT_BIND", "0.0.0.0")
BIND_PORT = int(os.environ.get("DNS_AGENT_PORT", "9100"))
AUTH_TOKEN = os.environ.get("DNS_AGENT_TOKEN", "").strip()
BIND_STATS_URL = os.environ.get("BIND_STATS_URL", "http://127.0.0.1:8053").rstrip("/")
CMD_TIMEOUT = int(os.environ.get("DNS_AGENT_TIMEOUT", "5"))
NODE_NAME = os.environ.get("DNS_NODE_NAME", os.uname().nodename)


def _fetch_url(url):
    req = urllib.request.Request(url, headers={"Accept": "application/json, text/xml"})
    with urllib.request.urlopen(req, timeout=CMD_TIMEOUT) as resp:
        return resp.read().decode("utf-8", errors="replace")


def _parse_iso_uptime(boot_time_str):
    if not boot_time_str:
        return 0
    try:
        dt = datetime.fromisoformat(boot_time_str.replace("Z", "+00:00"))
        return max(0, int((datetime.now(timezone.utc) - dt).total_seconds()))
    except Exception:
        return 0


def _estimate_rtt_ms(resolver_stats):
    """Estimate average RTT in ms from BIND9 QryRTT buckets."""
    buckets = [
        ("QryRTT10", 5.0),
        ("QryRTT100", 55.0),
        ("QryRTT500", 300.0),
        ("QryRTT800", 650.0),
        ("QryRTT1600", 1200.0),
        ("QryRTT1600+", 2000.0),
    ]
    weighted = 0.0
    count = 0
    for key, midpoint in buckets:
        val = int(resolver_stats.get(key, 0) or 0)
        weighted += val * midpoint
        count += val
    if count == 0:
        return 0.0
    return round(weighted / count, 2)



def _read_sysctl(key):
    try:
        out = subprocess.run(
            ["sysctl", "-n", key],
            capture_output=True,
            text=True,
            timeout=2,
            check=True,
        ).stdout.strip()
        return out
    except Exception:
        return ""


def _read_host_metrics():
    """Collect cross-platform CPU %, RAM usage, and host uptime (Linux/FreeBSD/OpenBSD)."""
    cpu_pct = None
    ram_pct = None
    ram_used_mb = None
    ram_total_mb = None
    host_uptime = None

    # --- CPU % ---
    if os.path.exists("/proc/stat"):
        def _snap_linux():
            with open("/proc/stat", "r", encoding="utf-8") as f:
                for line in f:
                    if line.startswith("cpu "):
                        vals = [int(x) for x in line.split()[1:]]
                        while len(vals) < 8:
                            vals.append(0)
                        return vals
            return None
        try:
            a = _snap_linux()
            time.sleep(0.2)
            b = _snap_linux()
            if a and b:
                d = [y - x for x, y in zip(a, b)]
                tot = sum(d)
                if tot > 0:
                    idle = d[3] + d[4]
                    cpu_pct = round(max(0.0, min(100.0, (tot - idle) / tot * 100.0)), 1)
        except Exception:
            pass
    else:
        # FreeBSD / OpenBSD: kern.cp_time -> user nice sys intr idle (or + spin on OpenBSD)
        try:
            raw1 = _read_sysctl("kern.cp_time").replace(",", " ").split()
            if len(raw1) >= 5:
                a = [int(x) for x in raw1]
                time.sleep(0.2)
                raw2 = _read_sysctl("kern.cp_time").replace(",", " ").split()
                b = [int(x) for x in raw2]
                if len(b) == len(a):
                    d = [y - x for x, y in zip(a, b)]
                    tot = sum(d)
                    if tot > 0:
                        idle = d[-1]  # idle is the last field on FreeBSD & OpenBSD
                        cpu_pct = round(max(0.0, min(100.0, (tot - idle) / tot * 100.0)), 1)
        except Exception:
            pass

    # --- RAM ---
    if os.path.exists("/proc/meminfo"):
        try:
            mem = {}
            with open("/proc/meminfo", "r", encoding="utf-8") as f:
                for line in f:
                    parts = line.split()
                    if len(parts) >= 2:
                        mem[parts[0].rstrip(":")] = int(parts[1])  # kB
            total_kb = mem.get("MemTotal", 0)
            if total_kb > 0:
                if "MemAvailable" in mem:
                    avail_kb = mem["MemAvailable"]
                else:
                    avail_kb = mem.get("MemFree", 0) + mem.get("Buffers", 0) + mem.get("Cached", 0)
                used_kb = max(0, total_kb - avail_kb)
                ram_total_mb = int(round(total_kb / 1024.0))
                ram_used_mb = int(round(used_kb / 1024.0))
                ram_pct = round(used_kb / total_kb * 100.0, 1)
        except Exception:
            pass
    else:
        try:
            phys = _read_sysctl("hw.physmem")
            if phys:
                total_b = int(phys)
                page_sz = int(_read_sysctl("vm.stats.vm.v_page_size") or "0")
                free_pg = int(_read_sysctl("vm.stats.vm.v_free_count") or "0")
                inact_pg = int(_read_sysctl("vm.stats.vm.v_inactive_count") or "0")
                if total_b > 0 and page_sz > 0 and (free_pg or inact_pg):
                    avail_b = (free_pg + inact_pg) * page_sz
                    used_b = max(0, total_b - avail_b)
                    ram_total_mb = int(round(total_b / (1024.0 * 1024.0)))
                    ram_used_mb = int(round(used_b / (1024.0 * 1024.0)))
                    ram_pct = round(used_b / total_b * 100.0, 1)
                elif total_b > 0:
                    # OpenBSD fallback via `top -b -n 1` Memory line
                    ram_total_mb = int(round(total_b / (1024.0 * 1024.0)))
                    top_out = subprocess.run(
                        ["top", "-b", "-n", "1"],
                        capture_output=True,
                        text=True,
                        timeout=3,
                    ).stdout
                    for line in top_out.splitlines():
                        if line.startswith("Memory:"):
                            # e.g. Memory: Real: 256M/1024M act/tot Free: 768M ...
                            for tok in line.split():
                                if "/" in tok and tok.endswith(("K", "M", "G")):
                                    used_s, tot_s = tok.split("/", 1)
                                    def _to_mb(s):
                                        s = s.strip().upper()
                                        if s.endswith("G"):
                                            return float(s[:-1]) * 1024.0
                                        if s.endswith("M"):
                                            return float(s[:-1])
                                        if s.endswith("K"):
                                            return float(s[:-1]) / 1024.0
                                        return float(s)
                                    u_mb = _to_mb(used_s)
                                    t_mb = _to_mb(tot_s)
                                    if t_mb > 0:
                                        ram_used_mb = int(round(u_mb))
                                        ram_total_mb = int(round(t_mb))
                                        ram_pct = round(u_mb / t_mb * 100.0, 1)
                                    break
                            break
        except Exception:
            pass

    # --- Host Uptime ---
    if os.path.exists("/proc/uptime"):
        try:
            with open("/proc/uptime", "r", encoding="utf-8") as f:
                host_uptime = int(float(f.read().split()[0]))
        except Exception:
            pass
    else:
        try:
            bt = _read_sysctl("kern.boottime")
            # FreeBSD: { sec = 1700000000, usec = 0 } ...  | OpenBSD: 1700000000
            if "sec =" in bt:
                sec_part = bt.split("sec =", 1)[1].split(",", 1)[0].strip()
                host_uptime = max(0, int(time.time()) - int(sec_part))
            elif bt.isdigit():
                host_uptime = max(0, int(time.time()) - int(bt))
        except Exception:
            pass

    return {
        "cpu_pct": cpu_pct,
        "ram_pct": ram_pct,
        "ram_used_mb": ram_used_mb,
        "ram_total_mb": ram_total_mb,
        "host_uptime_sec": host_uptime,
    }


def _build_payload(nsstats, qtypes, views_resolver, mem_inuse, uptime_sec):
    # Aggregate resolver stats across views (skipping internal _bind if others exist)
    active_views = [k for k in views_resolver.keys() if k != "_bind"] or list(views_resolver.keys())
    res_agg = {}
    for vname in active_views:
        for k, v in views_resolver.get(vname, {}).items():
            try:
                res_agg[k] = res_agg.get(k, 0) + int(v)
            except (TypeError, ValueError):
                pass

    req_v4 = int(nsstats.get("Requestv4", 0))
    req_v6 = int(nsstats.get("Requestv6", 0))
    total_queries = req_v4 + req_v6
    if total_queries == 0:
        total_queries = int(res_agg.get("Queryv4", 0)) + int(res_agg.get("Queryv6", 0))

    # Check multiple BIND9 counter names (depends on BIND 9.16/9.18/9.20 & view layout)
    cache_hits = int(
        res_agg.get("CacheHits")
        or res_agg.get("QueryHits")
        or nsstats.get("CacheHits")
        or nsstats.get("QueryHits")
        or 0
    )
    cache_miss = int(
        res_agg.get("CacheMisses")
        or res_agg.get("QueryMisses")
        or nsstats.get("CacheMisses")
        or nsstats.get("QueryMisses")
        or 0
    )
    # Fallback using classic BIND9 recursion counter (QryRecursion ~= cache misses)
    if (cache_hits + cache_miss) == 0 and total_queries > 0:
        rec_q = int(nsstats.get("QryRecursion", 0))
        if rec_q > 0:
            cache_miss = min(rec_q, total_queries)
            cache_hits = max(0, total_queries - cache_miss)
        else:
            q_v46 = int(res_agg.get("Queryv4", 0)) + int(res_agg.get("Queryv6", 0))
            if q_v46 > 0:
                cache_miss = min(q_v46, total_queries)
                cache_hits = max(0, total_queries - cache_miss)
    hit_denom = cache_hits + cache_miss
    if hit_denom == 0:
        hit_ratio = 0.0
    else:
        hit_ratio = (cache_hits / hit_denom) * 100.0

    q_a = int(qtypes.get("A", 0))
    q_aaaa = int(qtypes.get("AAAA", 0))
    q_mx = int(qtypes.get("MX", 0))
    q_txt = int(qtypes.get("TXT", 0))
    q_ptr = int(qtypes.get("PTR", 0))
    q_https = int(qtypes.get("HTTPS", 0))
    q_srv = int(qtypes.get("SRV", 0))
    known_q = q_a + q_aaaa + q_mx + q_txt + q_ptr + q_https + q_srv
    total_qtypes = sum(int(v) for v in qtypes.values()) if qtypes else total_queries
    q_other = max(0, total_qtypes - known_q)

    tcp_q = int(nsstats.get("ReqTCP", 0))
    udp_q = max(0, total_queries - tcp_q)
    rtt_avg = _estimate_rtt_ms(res_agg)

    sys_metrics = _read_host_metrics()
    val_ok = int(res_agg.get("ValOk", 0))
    val_neg_ok = int(res_agg.get("ValNegOk", 0))
    val_fail = int(res_agg.get("ValFail", 0))
    val_attempt = int(res_agg.get("ValAttempt", 0))
    val_secure = val_ok + val_neg_ok
    val_insecure = max(0, val_attempt - val_secure - val_fail)

    return {
        "status": "ok",
        "engine": "bind9",
        "node": NODE_NAME,
        "timestamp": int(time.time()),
        "uptime_sec": uptime_sec or (sys_metrics.get("host_uptime_sec") or 0),
        "system": sys_metrics,
        "cache": {
            "total_queries": total_queries,
            "hits": cache_hits,
            "miss": cache_miss,
            "hit_ratio_pct": round(hit_ratio, 2),
            "prefetch": int(res_agg.get("Prefetch", 0)),
            "expired_served": int(res_agg.get("ServeStale", 0)),
            "recursive_replies": int(res_agg.get("Queryv4", 0)) + int(res_agg.get("Queryv6", 0)),
            "query_timeout": int(res_agg.get("QueryTimeout", 0)),
            "mem_rrset_bytes": int(mem_inuse),
            "mem_msg_bytes": 0,
        },
        "latency": {
            "recursion_avg_ms": rtt_avg,
            "recursion_median_ms": rtt_avg,
        },
        "rcode": {
            "noerror": int(nsstats.get("QrySuccess", 0)),
            "nxdomain": int(nsstats.get("QryNXDOMAIN", 0)),
            "servfail": int(nsstats.get("QrySERVFAIL", 0)),
            "refused": int(nsstats.get("QryREFUSED", 0)),
            "formerr": int(nsstats.get("QryFORMERR", 0)),
            "nodata": int(nsstats.get("QryNxrrset", 0)),
        },
        "qtype": {
            "A": q_a,
            "AAAA": q_aaaa,
            "MX": q_mx,
            "TXT": q_txt,
            "PTR": q_ptr,
            "HTTPS": q_https,
            "SRV": q_srv,
            "OTHER": q_other,
        },
        "protocol": {
            "tcp": tcp_q,
            "udp": udp_q,
            "ipv6": req_v6,
        },
        "dnssec": {
            "secure": val_secure,
            "bogus": val_fail,
            "insecure": val_insecure,
            "attempts": val_attempt,
        },
    }


def fetch_bind_json():
    raw = _fetch_url(f"{BIND_STATS_URL}/json/v1")
    data = json.loads(raw)
    nsstats = data.get("nsstats", {}) or {}
    qtypes = data.get("qtypes", {}) or {}
    views_res = {}
    for vname, vdata in (data.get("views", {}) or {}).items():
        if isinstance(vdata, dict):
            merged = {}
            res_obj = vdata.get("resolver", {}) or {}
            if isinstance(res_obj.get("stats"), dict):
                merged.update(res_obj["stats"])
            if isinstance(res_obj.get("cachestats"), dict):
                for ck, cv in res_obj["cachestats"].items():
                    merged.setdefault(ck, cv)
            views_res[vname] = merged
    mem = data.get("memory", {}) or {}
    mem_inuse = mem.get("InUse", mem.get("TotalUse", 0)) or 0
    uptime_sec = _parse_iso_uptime(data.get("boot-time"))
    return _build_payload(nsstats, qtypes, views_res, mem_inuse, uptime_sec)


def fetch_bind_xml():
    raw = _fetch_url(f"{BIND_STATS_URL}/xml/v3")
    root = ET.fromstring(raw)

    nsstats = {}
    qtypes = {}
    views_res = {}
    mem_inuse = 0
    boot_time = None

    server = root.find("server")
    if server is not None:
        bt = server.find("boot-time")
        if bt is not None and bt.text:
            boot_time = bt.text.strip()
        for counters in server.findall("counters"):
            ctype = counters.attrib.get("type", "")
            target = None
            if ctype == "nsstat":
                target = nsstats
            elif ctype == "qtype":
                target = qtypes
            if target is not None:
                for c in counters.findall("counter"):
                    cname = c.attrib.get("name", "")
                    if cname and c.text:
                        target[cname] = int(c.text.strip())

    views = root.find("views")
    if views is not None:
        for view in views.findall("view"):
            vname = view.attrib.get("name", "default")
            vstats = {}
            for counters in view.findall("counters"):
                if counters.attrib.get("type") in ("resstat", "cache"):
                    for c in counters.findall("counter"):
                        cname = c.attrib.get("name", "")
                        if cname and c.text:
                            vstats[cname] = int(c.text.strip())
            views_res[vname] = vstats

    mem = root.find("memory/summary/InUse")
    if mem is not None and mem.text:
        mem_inuse = int(mem.text.strip())

    return _build_payload(nsstats, qtypes, views_res, mem_inuse, _parse_iso_uptime(boot_time))


def fetch_bind_stats():
    try:
        return fetch_bind_json()
    except Exception:
        return fetch_bind_xml()


class AgentHandler(BaseHTTPRequestHandler):
    def log_message(self, format, *args):
        sys.stderr.write(
            "[bind-agent] %s - %s\n" % (self.address_string(), format % args)
        )

    def _send_json(self, code, payload):
        body = json.dumps(payload, indent=2).encode("utf-8")
        self.send_response(code)
        self.send_header("Content-Type", "application/json; charset=utf-8")
        self.send_header("Content-Length", str(len(body)))
        self.send_header("Cache-Control", "no-store")
        self.end_headers()
        self.wfile.write(body)

    def _is_authorized(self, parsed):
        if not AUTH_TOKEN:
            return True
        header_tok = self.headers.get("X-Auth-Token", "").strip()
        auth_hdr = self.headers.get("Authorization", "").strip()
        if auth_hdr.lower().startswith("bearer "):
            header_tok = auth_hdr[7:].strip()
        qs_tok = parse_qs(parsed.query).get("token", [""])[0].strip()
        candidate = header_tok or qs_tok
        return bool(candidate) and hmac.compare_digest(candidate, AUTH_TOKEN)

    def do_GET(self):
        parsed = urlparse(self.path)
        if parsed.path == "/health":
            self._send_json(
                200,
                {
                    "status": "ok",
                    "engine": "bind9",
                    "node": NODE_NAME,
                    "timestamp": int(time.time()),
                },
            )
            return

        if not self._is_authorized(parsed):
            self._send_json(401, {"status": "error", "message": "unauthorized"})
            return

        if parsed.path in ("/", "/metrics", "/stats"):
            try:
                data = fetch_bind_stats()
                self._send_json(200, data)
            except urllib.error.URLError as exc:
                self._send_json(
                    502,
                    {
                        "status": "error",
                        "message": f"cannot reach BIND statistics-channels at {BIND_STATS_URL}",
                        "detail": str(exc)[:300],
                    },
                )
            except Exception as exc:
                self._send_json(500, {"status": "error", "message": str(exc)[:300]})
            return

        self._send_json(404, {"status": "error", "message": "not found"})


def main():
    server = ThreadingHTTPServer((BIND_HOST, BIND_PORT), AgentHandler)
    print(
        f"[bind-agent] Listening on http://{BIND_HOST}:{BIND_PORT} "
        f"(node={NODE_NAME}, stats={BIND_STATS_URL}, auth={'enabled' if AUTH_TOKEN else 'disabled'})",
        flush=True,
    )
    try:
        server.serve_forever()
    except KeyboardInterrupt:
        pass
    finally:
        server.server_close()


if __name__ == "__main__":
    main()
