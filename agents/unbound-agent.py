#!/usr/bin/env python3
"""
Lightweight HTTP JSON agent for Unbound DNS monitoring (stdlib only).
Exports cache hit/miss, hit ratio, prefetch, expired, latency, cache memory,
RCODEs, query types, protocols, and DNSSEC stats from `unbound-control`.
"""

import hmac
import json
import os
import subprocess
import sys
import time
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from urllib.parse import parse_qs, urlparse

BIND_HOST = os.environ.get("DNS_AGENT_BIND", "0.0.0.0")
BIND_PORT = int(os.environ.get("DNS_AGENT_PORT", "9100"))
AUTH_TOKEN = os.environ.get("DNS_AGENT_TOKEN", "").strip()
UNBOUND_CONTROL = os.environ.get("UNBOUND_CONTROL", "unbound-control")
UNBOUND_CONF = os.environ.get("UNBOUND_CONF", "").strip()
CMD_TIMEOUT = int(os.environ.get("DNS_AGENT_TIMEOUT", "5"))
NODE_NAME = os.environ.get("DNS_NODE_NAME", os.uname().nodename)


def _num(stats, key, default=0.0):
    try:
        return float(stats.get(key, default))
    except (TypeError, ValueError):
        return float(default)


def _int(stats, key, default=0):
    return int(round(_num(stats, key, default)))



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


def fetch_unbound_stats():
    cmd = [UNBOUND_CONTROL]
    if UNBOUND_CONF:
        cmd.extend(["-c", UNBOUND_CONF])
    cmd.append("stats_noreset")

    result = subprocess.run(
        cmd,
        capture_output=True,
        text=True,
        timeout=CMD_TIMEOUT,
        check=True,
    )

    raw = {}
    for line in result.stdout.splitlines():
        if "=" not in line:
            continue
        k, v = line.split("=", 1)
        raw[k.strip()] = v.strip()

    total_queries = _int(raw, "total.num.queries")
    cache_hits = _int(raw, "total.num.cachehits")
    cache_miss = _int(raw, "total.num.cachemiss")
    prefetch = _int(raw, "total.num.prefetch")
    expired = _int(raw, "total.num.expired")
    recursive_replies = _int(raw, "total.num.recursivereplies")

    hit_ratio = (cache_hits / total_queries * 100.0) if total_queries > 0 else 0.0
    rtt_avg_ms = _num(raw, "total.recursion.time.avg") * 1000.0
    rtt_median_ms = _num(raw, "total.recursion.time.median") * 1000.0

    q_a = _int(raw, "num.query.type.A")
    q_aaaa = _int(raw, "num.query.type.AAAA")
    q_mx = _int(raw, "num.query.type.MX")
    q_txt = _int(raw, "num.query.type.TXT")
    q_ptr = _int(raw, "num.query.type.PTR")
    q_https = _int(raw, "num.query.type.HTTPS")
    q_srv = _int(raw, "num.query.type.SRV")
    known_q = q_a + q_aaaa + q_mx + q_txt + q_ptr + q_https + q_srv
    q_other = max(0, total_queries - known_q)

    udp_q = _int(raw, "num.query.udp")
    if udp_q == 0 and total_queries > 0:
        tcp_q = _int(raw, "num.query.tcp")
        udp_q = max(0, total_queries - tcp_q)
    else:
        tcp_q = _int(raw, "num.query.tcp")

    sys_metrics = _read_host_metrics()

    return {
        "status": "ok",
        "engine": "unbound",
        "node": NODE_NAME,
        "timestamp": int(time.time()),
        "uptime_sec": _int(raw, "time.up") or (sys_metrics.get("host_uptime_sec") or 0),
        "system": sys_metrics,
        "cache": {
            "total_queries": total_queries,
            "hits": cache_hits,
            "miss": cache_miss,
            "hit_ratio_pct": round(hit_ratio, 2),
            "prefetch": prefetch,
            "expired_served": expired,
            "recursive_replies": recursive_replies,
            "requestlist_avg": round(_num(raw, "total.requestlist.avg"), 2),
            "requestlist_max": _int(raw, "total.requestlist.max"),
            "requestlist_overwritten": _int(raw, "total.requestlist.overwritten"),
            "requestlist_exceeded": _int(raw, "total.requestlist.exceeded"),
            "mem_rrset_bytes": _int(raw, "mem.cache.rrset"),
            "mem_msg_bytes": _int(raw, "mem.cache.message"),
            "mem_mod_validator_bytes": _int(raw, "mem.mod.validator"),
            "mem_mod_iterator_bytes": _int(raw, "mem.mod.iterator"),
        },
        "latency": {
            "recursion_avg_ms": round(rtt_avg_ms, 2),
            "recursion_median_ms": round(rtt_median_ms, 2),
        },
        "rcode": {
            "noerror": _int(raw, "num.answer.rcode.NOERROR"),
            "nxdomain": _int(raw, "num.answer.rcode.NXDOMAIN"),
            "servfail": _int(raw, "num.answer.rcode.SERVFAIL"),
            "refused": _int(raw, "num.answer.rcode.REFUSED"),
            "formerr": _int(raw, "num.answer.rcode.FORMERR"),
            "nodata": _int(raw, "num.answer.rcode.nodata"),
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
            "ipv6": _int(raw, "num.query.ipv6"),
        },
        "dnssec": {
            "secure": _int(raw, "num.answer.secure"),
            "bogus": _int(raw, "num.answer.bogus"),
            "insecure": _int(raw, "num.answer.insecure"),
        },
    }


class AgentHandler(BaseHTTPRequestHandler):
    def log_message(self, format, *args):
        sys.stderr.write(
            "[unbound-agent] %s - %s\n" % (self.address_string(), format % args)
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
                    "engine": "unbound",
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
                data = fetch_unbound_stats()
                self._send_json(200, data)
            except subprocess.TimeoutExpired:
                self._send_json(
                    504, {"status": "error", "message": "unbound-control timed out"}
                )
            except subprocess.CalledProcessError as exc:
                self._send_json(
                    502,
                    {
                        "status": "error",
                        "message": "unbound-control failed",
                        "detail": (exc.stderr or str(exc)).strip()[:300],
                    },
                )
            except FileNotFoundError:
                self._send_json(
                    500,
                    {
                        "status": "error",
                        "message": f"binary not found: {UNBOUND_CONTROL}",
                    },
                )
            except Exception as exc:
                self._send_json(
                    500, {"status": "error", "message": str(exc)[:300]}
                )
            return

        self._send_json(404, {"status": "error", "message": "not found"})


def main():
    server = ThreadingHTTPServer((BIND_HOST, BIND_PORT), AgentHandler)
    print(
        f"[unbound-agent] Listening on http://{BIND_HOST}:{BIND_PORT} "
        f"(node={NODE_NAME}, auth={'enabled' if AUTH_TOKEN else 'disabled'})",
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
