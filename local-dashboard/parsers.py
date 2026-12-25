#!/usr/bin/env python3
"""
Unified metric parsers for local-dashboard:
- Repo JSON agents (`unbound-agent.py` / `bind-agent.py`, v2 nested & v1 flat)
- `dnsdist` webserver JSON API (`/api/v1/servers/localhost/statistics`)
- Prometheus text exposition: `unbound_exporter` and `bind_exporter`

All parsers return a unified snapshot dict with cumulative counters + gauges.
"""

import json
import re
import time
from typing import Dict, List, Optional, Tuple

_PROM_LINE_RE = re.compile(
    r'^([a-zA-Z_:][a-zA-Z0-9_:]*)'
    r'(?:\{([^}]*)\})?\s+'
    r'([-+]?(?:\d+\.?\d*|\.\d+)(?:[eE][-+]?\d+)?|[+-]?Inf|NaN)'
)
_LABEL_RE = re.compile(r'([a-zA-Z_][a-zA-Z0-9_]*)="((?:\\.|[^"\\])*)"')


def _to_float(val, default: float = 0.0) -> float:
    try:
        f = float(val)
        if f != f or f in (float("inf"), float("-inf")):
            return default
        return f
    except (TypeError, ValueError):
        return default


def parse_prometheus_text(text: str) -> List[Tuple[str, Dict[str, str], float]]:
    """Parse Prometheus text exposition format (stdlib only)."""
    samples = []
    for raw_line in text.splitlines():
        line = raw_line.strip()
        if not line or line.startswith("#"):
            continue
        m = _PROM_LINE_RE.match(line)
        if not m:
            continue
        name, labels_str, val_str = m.group(1), m.group(2), m.group(3)
        labels = {}
        if labels_str:
            for lm in _LABEL_RE.finditer(labels_str):
                labels[lm.group(1)] = lm.group(2).replace('\\"', '"').replace("\\\\", "\\")
        samples.append((name, labels, _to_float(val_str, 0.0)))
    return samples


def _sum_metric(samples, name: str, label_filter: Optional[Dict[str, str]] = None) -> float:
    total = 0.0
    for s_name, s_labels, val in samples:
        if s_name != name:
            continue
        if label_filter:
            if any(s_labels.get(k) != v for k, v in label_filter.items()):
                continue
        total += val
    return total


def _first_metric(samples, *names: str) -> Optional[float]:
    for target in names:
        found = False
        total = 0.0
        for s_name, _, val in samples:
            if s_name == target:
                total += val
                found = True
        if found:
            return total
    return None


def _sum_by_label(samples, name: str, label_key: str) -> Dict[str, float]:
    out: Dict[str, float] = {}
    for s_name, s_labels, val in samples:
        if s_name == name and label_key in s_labels:
            k = s_labels[label_key]
            out[k] = out.get(k, 0.0) + val
    return out


def _estimate_prom_histogram_avg_ms(samples, bucket_name: str) -> float:
    """Estimate average latency in ms from cumulative Prometheus histogram buckets."""
    buckets = []
    for s_name, s_labels, val in samples:
        if s_name == bucket_name and "le" in s_labels:
            le_s = s_labels["le"]
            if le_s == "+Inf":
                buckets.append((float("inf"), val))
            else:
                buckets.append((_to_float(le_s, 0.0), val))
    if not buckets:
        return 0.0
    buckets.sort(key=lambda x: x[0])
    prev_le = 0.0
    prev_cnt = 0.0
    weighted = 0.0
    total = 0.0
    for le, cnt in buckets:
        delta = max(0.0, cnt - prev_cnt)
        if delta > 0:
            if le == float("inf"):
                mid_s = prev_le * 1.5
            else:
                mid_s = (prev_le + le) / 2.0
            weighted += delta * mid_s
            total += delta
        if le != float("inf"):
            prev_le = le
        prev_cnt = cnt
    return round((weighted / total) * 1000.0, 2) if total > 0 else 0.0


def parse_agent_json(d: dict) -> dict:
    """Parse this repo's unbound-agent.py / bind-agent.py JSON (v2 nested or v1 flat)."""
    c = d.get("cache", d) if isinstance(d.get("cache"), dict) else d
    l = d.get("latency", d) if isinstance(d.get("latency"), dict) else d
    r = d.get("rcode", d) if isinstance(d.get("rcode"), dict) else d
    s = d.get("dnssec", d) if isinstance(d.get("dnssec"), dict) else d
    sy = d.get("system", d) if isinstance(d.get("system"), dict) else d
    qt = d.get("qtype", {}) if isinstance(d.get("qtype"), dict) else {}
    pr = d.get("protocol", {}) if isinstance(d.get("protocol"), dict) else {}

    hits = _to_float(c.get("hits", 0))
    miss = _to_float(c.get("miss", 0))
    mem_rrset = _to_float(c.get("mem_rrset_bytes", c.get("mem_rrset", 0)))
    mem_msg = _to_float(c.get("mem_msg_bytes", c.get("mem_msg", 0)))
    rtt_avg = _to_float(l.get("recursion_avg_ms", l.get("rtt_ms", 0)))
    rtt_med = _to_float(l.get("recursion_median_ms", rtt_avg))

    return {
        "format": "agent",
        "engine": d.get("engine"),
        "online": True,
        "uptime_sec": int(_to_float(d.get("uptime_sec", d.get("uptime", 0)))),
        "counters": {
            "hits": hits,
            "miss": miss,
            "noerror": _to_float(r.get("noerror", 0)),
            "nxdomain": _to_float(r.get("nxdomain", 0)),
            "servfail": _to_float(r.get("servfail", 0)),
            "refused": _to_float(r.get("refused", 0)),
            "bogus": _to_float(s.get("bogus", 0)),
            "prefetch": _to_float(c.get("prefetch", 0)),
            "expired": _to_float(c.get("expired_served", c.get("expired", 0))),
        },
        "gauges": {
            "rtt_ms": round(rtt_avg, 2),
            "rtt_median_ms": round(rtt_med, 2),
            "mem_rrset_mb": round(mem_rrset / (1024.0 * 1024.0), 1),
            "mem_msg_mb": round(mem_msg / (1024.0 * 1024.0), 1),
            "cpu_pct": _to_float(sy.get("cpu_pct")) if sy.get("cpu_pct") is not None else None,
            "ram_pct": _to_float(sy.get("ram_pct")) if sy.get("ram_pct") is not None else None,
            "ram_used_mb": _to_float(sy.get("ram_used_mb")) if sy.get("ram_used_mb") is not None else None,
            "ram_total_mb": _to_float(sy.get("ram_total_mb")) if sy.get("ram_total_mb") is not None else None,
        },
        "qtype": {k: int(_to_float(v)) for k, v in qt.items()},
        "protocol": {k: int(_to_float(v)) for k, v in pr.items()},
        "dnssec": {
            "secure": int(_to_float(s.get("secure", 0))),
            "insecure": int(_to_float(s.get("insecure", 0))),
            "bogus": int(_to_float(s.get("bogus", 0))),
        },
    }


def parse_dnsdist_json(arr: list) -> dict:
    """Parse dnsdist `/api/v1/servers/localhost/statistics` JSON array."""
    m = {item.get("name"): item.get("value") for item in arr if isinstance(item, dict)}

    def _g(*keys: str) -> float:
        for k in keys:
            if k in m and m[k] is not None:
                return _to_float(m[k], 0.0)
        return 0.0

    hits = _g("cache-hits")
    miss = _g("cache-misses")
    noerror = _g("frontend-noerror", "noerror-responses")
    nxdomain = _g("frontend-nxdomain", "nxdomain-responses")
    servfail = _g("frontend-servfail", "servfail-responses")
    refused = _g("rule-drop") + _g("acl-drops") + _g("rule-refused") + _g("drops")
    rtt_ms = _g("latency-avg100") / 1000.0 if m.get("latency-avg100") is not None else 0.0
    rtt_med = _g("latency-avg1000") / 1000.0 if m.get("latency-avg1000") is not None else rtt_ms
    mem_bytes = _g("real-memory-usage")

    return {
        "format": "dnsdist",
        "engine": "DNSdist",
        "online": True,
        "uptime_sec": int(_g("uptime")),
        "counters": {
            "hits": hits,
            "miss": miss,
            "noerror": noerror,
            "nxdomain": nxdomain,
            "servfail": servfail,
            "refused": refused,
            "bogus": 0.0,
            "prefetch": 0.0,
            "expired": 0.0,
        },
        "gauges": {
            "rtt_ms": round(rtt_ms, 2),
            "rtt_median_ms": round(rtt_med, 2),
            "mem_rrset_mb": round(mem_bytes / (1024.0 * 1024.0), 1),
            "mem_msg_mb": 0.0,
            "cpu_pct": None,
            "ram_pct": None,
            "ram_used_mb": None,
            "ram_total_mb": None,
        },
        "qtype": {},
        "protocol": {
            "udp": int(_g("queries") - _g("tcp-queries")) if _g("queries") > 0 else 0,
            "tcp": int(_g("tcp-queries")),
            "ipv6": 0,
        },
        "dnssec": {"secure": 0, "insecure": 0, "bogus": 0},
    }


def parse_unbound_exporter(samples: List[Tuple[str, Dict[str, str], float]]) -> dict:
    """Map Prometheus `unbound_exporter` metrics into unified snapshot."""
    up = _first_metric(samples, "unbound_up")
    online = True if up is None else up >= 1.0

    hits = _first_metric(samples, "unbound_hits_total", "unbound_cache_hits_total", "unbound_answer_hits_total") or 0.0
    miss = _first_metric(samples, "unbound_misses_total", "unbound_cache_misses_total", "unbound_answer_misses_total")
    queries = _first_metric(samples, "unbound_queries_total", "unbound_query_total") or 0.0
    if miss is None:
        miss = max(0.0, queries - hits) if queries > 0 else 0.0

    rcodes = _sum_by_label(samples, "unbound_answer_rcodes_total", "rcode")
    if not rcodes:
        rcodes = _sum_by_label(samples, "unbound_answer_rcode_total", "rcode")
    noerror = rcodes.get("NOERROR", _first_metric(samples, "unbound_answer_rcode_noerror_total") or 0.0)
    nxdomain = rcodes.get("NXDOMAIN", _first_metric(samples, "unbound_answer_rcode_nxdomain_total") or 0.0)
    servfail = rcodes.get("SERVFAIL", _first_metric(samples, "unbound_answer_rcode_servfail_total") or 0.0)
    refused = rcodes.get("REFUSED", _first_metric(samples, "unbound_answer_rcode_refused_total") or 0.0)

    prefetch = _first_metric(samples, "unbound_prefetches_total", "unbound_prefetch_total", "unbound_num_prefetch_total") or 0.0
    expired = _first_metric(samples, "unbound_expired_total", "unbound_num_expired_total", "unbound_expired_served_total") or 0.0
    bogus = _first_metric(samples, "unbound_answer_bogus_total", "unbound_dnssec_bogus_total") or 0.0
    secure = _first_metric(samples, "unbound_answer_secure_total", "unbound_dnssec_secure_total") or 0.0
    insecure = _first_metric(samples, "unbound_answer_insecure_total", "unbound_dnssec_insecure_total") or 0.0

    rtt_avg_s = _first_metric(
        samples,
        "unbound_recursion_time_seconds_avg",
        "unbound_response_time_seconds_avg",
    )
    if rtt_avg_s is not None:
        rtt_ms = rtt_avg_s * 1000.0
    else:
        rtt_ms = _estimate_prom_histogram_avg_ms(samples, "unbound_response_time_seconds_bucket")

    rtt_med_s = _first_metric(samples, "unbound_recursion_time_seconds_median")
    rtt_med_ms = (rtt_med_s * 1000.0) if rtt_med_s is not None else rtt_ms

    mem_caches = _sum_by_label(samples, "unbound_memory_caches_bytes", "cache")
    mem_rrset = mem_caches.get("rrset", _first_metric(samples, "unbound_memory_cache_rrset_bytes") or 0.0)
    mem_msg = mem_caches.get("message", _first_metric(samples, "unbound_memory_cache_message_bytes") or 0.0)

    uptime = int(_first_metric(samples, "unbound_time_up_seconds_total", "unbound_time_up_seconds") or 0)

    qtypes_raw = _sum_by_label(samples, "unbound_query_types_total", "type")
    known = ("A", "AAAA", "HTTPS", "TXT", "PTR", "MX", "SRV")
    qtype = {k: int(qtypes_raw.get(k, 0)) for k in known}
    other = sum(int(v) for k, v in qtypes_raw.items() if k not in known)
    qtype["OTHER"] = max(0, other)

    tcp_q = int(_first_metric(samples, "unbound_query_tcp_total") or 0)
    udp_q = int(_first_metric(samples, "unbound_query_udp_total") or max(0.0, (queries or (hits + miss)) - tcp_q))
    ipv6_q = int(_first_metric(samples, "unbound_query_ipv6_total") or 0)

    return {
        "format": "unbound_exporter",
        "engine": "Unbound",
        "online": online,
        "uptime_sec": uptime,
        "counters": {
            "hits": hits,
            "miss": miss,
            "noerror": noerror,
            "nxdomain": nxdomain,
            "servfail": servfail,
            "refused": refused,
            "bogus": bogus,
            "prefetch": prefetch,
            "expired": expired,
        },
        "gauges": {
            "rtt_ms": round(rtt_ms, 2),
            "rtt_median_ms": round(rtt_med_ms, 2),
            "mem_rrset_mb": round(mem_rrset / (1024.0 * 1024.0), 1),
            "mem_msg_mb": round(mem_msg / (1024.0 * 1024.0), 1),
            "cpu_pct": None,
            "ram_pct": None,
            "ram_used_mb": None,
            "ram_total_mb": None,
        },
        "qtype": qtype,
        "protocol": {"udp": udp_q, "tcp": tcp_q, "ipv6": ipv6_q},
        "dnssec": {"secure": int(secure), "insecure": int(insecure), "bogus": int(bogus)},
    }


def parse_bind_exporter(samples: List[Tuple[str, Dict[str, str], float]]) -> dict:
    """Map Prometheus `bind_exporter` metrics into unified snapshot."""
    up = _first_metric(samples, "bind_up")
    online = True if up is None else up >= 1.0

    # Incoming queries / requests
    req_by_type = _sum_by_label(samples, "bind_incoming_requests_total", "type")
    qtypes_raw = _sum_by_label(samples, "bind_incoming_queries_total", "type")
    total_incoming = sum(req_by_type.values()) if req_by_type else sum(qtypes_raw.values())
    tcp_q = int(req_by_type.get("TCP", _first_metric(samples, "bind_incoming_requests_tcp_total") or 0))
    udp_q = int(req_by_type.get("UDP", max(0.0, total_incoming - tcp_q)))
    ipv6_q = int(req_by_type.get("IPv6", 0))

    # Hits & misses (handles BIND exporter versions)
    hits = _first_metric(
        samples,
        "bind_resolver_cache_hits_total",
        "bind_resolver_query_hits_total",
    )
    miss = _first_metric(
        samples,
        "bind_resolver_cache_misses_total",
        "bind_resolver_query_misses_total",
    )
    if hits is None and miss is None:
        rec_q = _first_metric(samples, "bind_resolver_queries_total") or 0.0
        if total_incoming > 0 and rec_q > 0:
            miss = min(rec_q, total_incoming)
            hits = max(0.0, total_incoming - miss)
        else:
            hits = 0.0
            miss = rec_q
    hits = hits or 0.0
    miss = miss or 0.0

    # RCODE responses
    resp = _sum_by_label(samples, "bind_responses_total", "result")
    err_resp = _sum_by_label(samples, "bind_resolver_response_errors_total", "error")
    noerror = resp.get("Success", _first_metric(samples, "bind_resolver_queries_total") or 0.0)
    nxdomain = resp.get("NXDOMAIN", err_resp.get("NXDOMAIN", 0.0))
    servfail = resp.get("SERVFAIL", err_resp.get("SERVFAIL", 0.0))
    refused = resp.get("REFUSED", err_resp.get("REFUSED", 0.0))

    # DNSSEC
    val_ok = _sum_metric(samples, "bind_resolver_dnssec_validation_success_total")
    val_fail = _sum_metric(samples, "bind_resolver_dnssec_validation_errors_total")
    val_attempt = _sum_metric(samples, "bind_resolver_dnssec_validation_attempts_total")
    val_insecure = max(0.0, val_attempt - val_ok - val_fail) if val_attempt > 0 else 0.0

    # Latency from histogram buckets
    rtt_ms = _estimate_prom_histogram_avg_ms(samples, "bind_resolver_query_duration_seconds_bucket")

    mem_bytes = _first_metric(samples, "bind_memory_in_use_bytes", "bind_memory_total_use_bytes") or 0.0
    boot_ts = _first_metric(samples, "bind_boot_time_seconds")
    uptime = max(0, int(time.time() - boot_ts)) if boot_ts and boot_ts > 0 else 0

    prefetch = _first_metric(samples, "bind_resolver_prefetch_total") or 0.0
    expired = _first_metric(samples, "bind_resolver_serve_stale_total", "bind_resolver_expired_total") or 0.0

    known = ("A", "AAAA", "HTTPS", "TXT", "PTR", "MX", "SRV")
    qtype = {k: int(qtypes_raw.get(k, 0)) for k in known}
    other = sum(int(v) for k, v in qtypes_raw.items() if k not in known)
    qtype["OTHER"] = max(0, other)

    return {
        "format": "bind_exporter",
        "engine": "BIND9",
        "online": online,
        "uptime_sec": uptime,
        "counters": {
            "hits": hits,
            "miss": miss,
            "noerror": noerror,
            "nxdomain": nxdomain,
            "servfail": servfail,
            "refused": refused,
            "bogus": val_fail,
            "prefetch": prefetch,
            "expired": expired,
        },
        "gauges": {
            "rtt_ms": round(rtt_ms, 2),
            "rtt_median_ms": round(rtt_ms, 2),
            "mem_rrset_mb": round(mem_bytes / (1024.0 * 1024.0), 1),
            "mem_msg_mb": 0.0,
            "cpu_pct": None,
            "ram_pct": None,
            "ram_used_mb": None,
            "ram_total_mb": None,
        },
        "qtype": qtype,
        "protocol": {"udp": udp_q, "tcp": tcp_q, "ipv6": ipv6_q},
        "dnssec": {"secure": int(val_ok), "insecure": int(val_insecure), "bogus": int(val_fail)},
    }


def parse_unbound_control_output(text: str) -> dict:
    """Parse raw `unbound-control stats_noreset` key=value output into unified snapshot."""
    raw: Dict[str, str] = {}
    for line in text.splitlines():
        if "=" not in line:
            continue
        k, v = line.split("=", 1)
        raw[k.strip()] = v.strip()

    def _gi(k: str) -> float:
        return _to_float(raw.get(k, 0.0), 0.0)

    total_q = _gi("total.num.queries")
    q_a = int(_gi("num.query.type.A"))
    q_aaaa = int(_gi("num.query.type.AAAA"))
    q_mx = int(_gi("num.query.type.MX"))
    q_txt = int(_gi("num.query.type.TXT"))
    q_ptr = int(_gi("num.query.type.PTR"))
    q_https = int(_gi("num.query.type.HTTPS"))
    q_srv = int(_gi("num.query.type.SRV"))
    known = q_a + q_aaaa + q_mx + q_txt + q_ptr + q_https + q_srv
    q_other = max(0, int(total_q) - known)

    tcp_q = int(_gi("num.query.tcp"))
    udp_q = int(_gi("num.query.udp"))
    if udp_q == 0 and total_q > 0:
        udp_q = max(0, int(total_q) - tcp_q)

    return {
        "format": "unbound_local",
        "engine": "Unbound",
        "online": True,
        "uptime_sec": int(_gi("time.up")),
        "counters": {
            "hits": _gi("total.num.cachehits"),
            "miss": _gi("total.num.cachemiss"),
            "noerror": _gi("num.answer.rcode.NOERROR"),
            "nxdomain": _gi("num.answer.rcode.NXDOMAIN"),
            "servfail": _gi("num.answer.rcode.SERVFAIL"),
            "refused": _gi("num.answer.rcode.REFUSED"),
            "bogus": _gi("num.answer.bogus"),
            "prefetch": _gi("total.num.prefetch"),
            "expired": _gi("total.num.expired"),
        },
        "gauges": {
            "rtt_ms": round(_gi("total.recursion.time.avg") * 1000.0, 2),
            "rtt_median_ms": round(_gi("total.recursion.time.median") * 1000.0, 2),
            "mem_rrset_mb": round(_gi("mem.cache.rrset") / (1024.0 * 1024.0), 1),
            "mem_msg_mb": round(_gi("mem.cache.message") / (1024.0 * 1024.0), 1),
            "cpu_pct": None,
            "ram_pct": None,
            "ram_used_mb": None,
            "ram_total_mb": None,
        },
        "qtype": {
            "A": q_a, "AAAA": q_aaaa, "MX": q_mx, "TXT": q_txt,
            "PTR": q_ptr, "HTTPS": q_https, "SRV": q_srv, "OTHER": q_other,
        },
        "protocol": {"udp": udp_q, "tcp": tcp_q, "ipv6": int(_gi("num.query.ipv6"))},
        "dnssec": {
            "secure": int(_gi("num.answer.secure")),
            "insecure": int(_gi("num.answer.insecure")),
            "bogus": int(_gi("num.answer.bogus")),
        },
    }


def parse_payload(body: str, hint_format: str = "auto") -> dict:
    """Auto-detect or parse payload using explicit hint_format."""
    fmt = (hint_format or "auto").lower().strip()
    stripped = body.lstrip()

    if fmt == "unbound_local":
        return parse_unbound_control_output(body)
    if fmt == "dnsdist":
        return parse_dnsdist_json(json.loads(body))
    if fmt == "agent":
        return parse_agent_json(json.loads(body))
    if fmt == "unbound_exporter":
        return parse_unbound_exporter(parse_prometheus_text(body))
    if fmt == "bind_exporter":
        return parse_bind_exporter(parse_prometheus_text(body))

    # Auto-detect by body shape
    if stripped.startswith("{") or stripped.startswith("["):
        data = json.loads(body)
        if isinstance(data, list):
            return parse_dnsdist_json(data)
        if isinstance(data, dict):
            return parse_agent_json(data)

    samples = parse_prometheus_text(body)
    names = {s[0] for s in samples}
    if any(n.startswith("bind_") for n in names):
        return parse_bind_exporter(samples)
    if any(n.startswith("unbound_") for n in names):
        return parse_unbound_exporter(samples)
    raise ValueError("Unrecognized metrics payload format (expected repo agent JSON, dnsdist JSON, unbound_exporter, or bind_exporter)")
