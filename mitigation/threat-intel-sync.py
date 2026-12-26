#!/usr/bin/env python3
"""
Threat Intel & Judol/Malware Blocker:
  1. Per-Domain NXDOMAIN blocking (safe for Cloudflare/CDN-hosted domains):
     - Fetches Malware/Phishing/C2 domain feeds (URLhaus, Hagezi TIF) + local judol-domains.txt
     - Generates Unbound local-zone (`always_nxdomain`), BIND9 RPZ (`CNAME .`), and DNSdist list.
  2. Pure Malware C2 / Botnet IP Blackhole -> MikroTik Router RTBH:
     - Fetches pure C2/Botnet IP feeds (Feodo Tracker, Spamhaus DROP)
     - Filters out private IPs, own prefixes, and major CDN/DNS ranges (Cloudflare, Google, etc.)
     - Optionally pushes verified C2 IPs to Router RTBH via mikrotik_api.py (--push-rtbh).

Pure Python 3 stdlib only. Safe to run via cron every 1-6 hours.
"""

import argparse
from datetime import datetime, timezone
import ipaddress
import json
import os
from pathlib import Path
import re
import subprocess
import sys
import urllib.request

SCRIPT_DIR = Path(__file__).resolve().parent
DEFAULT_LOCAL_DOMAINS = SCRIPT_DIR / "judol-domains.txt"
STATUS_FILE = Path(os.environ.get("THREAT_STATUS_FILE", "/tmp/threat-intel-status.json"))

DOMAIN_FEEDS = [
    ("urlhaus", "https://urlhaus.abuse.ch/downloads/hostfile/"),
    ("hagezi_tif", "https://raw.githubusercontent.com/hagezi/dns-blocklists/main/domains/tif.txt"),
]

IP_FEEDS = [
    ("feodo_c2", "https://feodotracker.abuse.ch/downloads/ipblocklist.txt"),
    ("spamhaus_drop", "https://www.spamhaus.org/drop/drop.txt"),
]

# Critical anti-collateral-damage guard: NEVER blackhole CDN, public DNS, or private ranges
PROTECTED_NETS = [
    ipaddress.ip_network(cidr) for cidr in (
        "0.0.0.0/8", "10.0.0.0/8", "100.64.0.0/10", "127.0.0.0/8",
        "169.254.0.0/16", "172.16.0.0/12", "192.0.2.0/24", "192.168.0.0/16",
        "198.51.100.0/24", "203.0.113.0/24", "224.0.0.0/4",
        # Public DNS
        "1.1.1.1/32", "1.0.0.1/32", "8.8.8.8/32", "8.8.4.4/32", "9.9.9.9/32",
        # Cloudflare IPv4
        "103.21.244.0/22", "103.22.200.0/22", "103.31.4.0/22", "104.16.0.0/12",
        "108.162.192.0/18", "131.0.72.0/22", "141.101.64.0/18", "162.158.0.0/15",
        "172.64.0.0/13", "173.245.48.0/20", "188.114.96.0/20", "190.93.240.0/20",
        "197.234.240.0/22", "198.41.128.0/17",
    )
]

DOMAIN_RE = re.compile(r"^(?:[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.)+[a-z]{2,24}$")


def _fetch_lines(url: str, timeout: float = 15.0):
    req = urllib.request.Request(url, headers={"User-Agent": "dns-monitoring-threat/1.0"})
    with urllib.request.urlopen(req, timeout=timeout) as resp:
        return resp.read().decode("utf-8", errors="replace").splitlines()


def _parse_domain_line(raw: str) -> str:
    line = raw.split("#", 1)[0].strip().lower()
    if not line:
        return ""
    parts = line.split()
    if len(parts) >= 2 and parts[0] in ("0.0.0.0", "127.0.0.1", "::", "::1"):
        dom = parts[1].strip(".")
    else:
        dom = parts[0].strip(".")
    if dom in ("localhost", "localhost.localdomain") or not DOMAIN_RE.match(dom):
        return ""
    return dom


def _is_protected_ip(ip_or_cidr: str, extra_nets) -> bool:
    try:
        net = ipaddress.ip_network(ip_or_cidr, strict=False)
    except ValueError:
        return True
    if net.version != 4:
        return True
    for p in PROTECTED_NETS + extra_nets:
        if net.overlaps(p):
            return True
    return False


def collect_domains(local_file: Path, skip_remote: bool = False):
    domains = set()
    sources = {}
    if local_file.exists():
        cnt = 0
        for line in local_file.read_text(encoding="utf-8", errors="replace").splitlines():
            d = _parse_domain_line(line)
            if d:
                domains.add(d)
                cnt += 1
        sources[local_file.name] = cnt

    if not skip_remote:
        for name, url in DOMAIN_FEEDS:
            try:
                cnt = 0
                for line in _fetch_lines(url):
                    d = _parse_domain_line(line)
                    if d:
                        domains.add(d)
                        cnt += 1
                sources[name] = cnt
            except Exception as exc:
                sources[name] = f"error: {str(exc)[:80]}"
    return sorted(domains), sources


def collect_c2_ips(extra_nets, skip_remote: bool = False):
    ips = set()
    sources = {}
    if skip_remote:
        return [], sources
    for name, url in IP_FEEDS:
        try:
            cnt = 0
            for raw in _fetch_lines(url):
                line = raw.split("#", 1)[0].split(";", 1)[0].strip()
                if not line:
                    continue
                token = line.split()[0]
                if not _is_protected_ip(token, extra_nets):
                    ips.add(token)
                    cnt += 1
            sources[name] = cnt
        except Exception as exc:
            sources[name] = f"error: {str(exc)[:80]}"
    return sorted(ips), sources


def write_unbound_nxdomain(domains, out_path: Path):
    out_path.parent.mkdir(parents=True, exist_ok=True)
    lines = ["# Auto-generated by threat-intel-sync.py (always_nxdomain)"]
    for d in domains:
        lines.append(f'local-zone: "{d}." always_nxdomain')
    out_path.write_text("\n".join(lines) + "\n", encoding="utf-8")


def write_bind_rpz(domains, out_path: Path):
    out_path.parent.mkdir(parents=True, exist_ok=True)
    serial = datetime.now(timezone.utc).strftime("%Y%m%d%H")
    header = [
        "$TTL 60",
        f"@ IN SOA localhost. root.localhost. ({serial} 3600 600 86400 60)",
        "  IN NS  localhost.",
        "; Auto-generated by threat-intel-sync.py (NXDOMAIN)",
    ]
    body = [f"{d}. CNAME ." for d in domains]
    out_path.write_text("\n".join(header + body) + "\n", encoding="utf-8")


def write_dnsdist_list(domains, out_path: Path):
    out_path.parent.mkdir(parents=True, exist_ok=True)
    out_path.write_text("\n".join(domains) + "\n", encoding="utf-8")


def push_rtbh_ips(ips, max_push: int, dry_run: bool):
    host = os.environ.get("MIKROTIK_HOST", "").strip()
    user = os.environ.get("MIKROTIK_USER", "").strip()
    pw = os.environ.get("MIKROTIK_PASS", "").strip()
    port = os.environ.get("MIKROTIK_PORT", "8729").strip()
    ros_ver = os.environ.get("MIKROTIK_ROS_VER", "7").strip()
    mode = os.environ.get("MIKROTIK_MODE", "route").strip()

    # Only push /32 host IPs cleanly to avoid broad route entries
    host_ips = [ip for ip in ips if "/" not in ip or ip.endswith("/32")][:max_push]
    if dry_run or not (host and user and pw):
        return {"pushed": 0, "candidate_count": len(host_ips), "dry_run": True}

    api_script = SCRIPT_DIR / "mikrotik_api.py"
    pushed = 0
    for ip in host_ips:
        clean_ip = ip.split("/")[0]
        res = subprocess.run(
            [
                sys.executable, str(api_script),
                "--host", host, "--port", port, "--ssl",
                "--user", user, "--pass", pw,
                "--ros-ver", ros_ver, "--mode", mode,
                "--action", "ban", "--ip", clean_ip, "--pps", "0",
            ],
            capture_output=True, text=True, timeout=6,
        )
        if res.returncode == 0:
            pushed += 1
    return {"pushed": pushed, "candidate_count": len(host_ips), "dry_run": False}


def main():
    p = argparse.ArgumentParser(description="Sync Judol/Malware NXDOMAIN lists & C2 IP RTBH")
    p.add_argument("--local-domains", default=str(DEFAULT_LOCAL_DOMAINS))
    p.add_argument("--unbound-out", default="/etc/unbound/unbound.conf.d/threat-nxdomain.conf")
    p.add_argument("--bind-rpz-out", default="")
    p.add_argument("--dnsdist-out", default="")
    p.add_argument("--protect-net", action="append", default=["160.22.6.0/24"], help="Own/protected CIDR never to blackhole")
    p.add_argument("--push-rtbh", action="store_true", help="Push verified non-CDN C2 IPs to Router RTBH via mikrotik_api.py")
    p.add_argument("--max-rtbh", type=int, default=100, help="Safety cap on C2 IPs pushed per run")
    p.add_argument("--skip-remote", action="store_true", help="Only process local domain file")
    p.add_argument("--dry-run", action="store_true")
    args = p.parse_args()

    extra_nets = [ipaddress.ip_network(c, strict=False) for c in args.protect_net if c]
    domains, dom_sources = collect_domains(Path(args.local_domains), skip_remote=args.skip_remote)
    c2_ips, ip_sources = collect_c2_ips(extra_nets, skip_remote=args.skip_remote)

    if not args.dry_run:
        if args.unbound_out:
            write_unbound_nxdomain(domains, Path(args.unbound_out))
        if args.bind_rpz_out:
            write_bind_rpz(domains, Path(args.bind_rpz_out))
        if args.dnsdist_out:
            write_dnsdist_list(domains, Path(args.dnsdist_out))

    rtbh_res = {"pushed": 0, "candidate_count": len(c2_ips), "dry_run": True}
    if args.push_rtbh:
        rtbh_res = push_rtbh_ips(c2_ips, args.max_rtbh, args.dry_run)

    status = {
        "updated_at": datetime.now(timezone.utc).strftime("%Y-%m-%d %H:%M:%S UTC"),
        "domain_count": len(domains),
        "domain_sources": dom_sources,
        "c2_ip_count": len(c2_ips),
        "ip_sources": ip_sources,
        "rtbh": rtbh_res,
        "dry_run": args.dry_run,
    }
    try:
        STATUS_FILE.parent.mkdir(parents=True, exist_ok=True)
        STATUS_FILE.write_text(json.dumps(status, indent=2), encoding="utf-8")
    except Exception:
        pass
    print(json.dumps(status, indent=2))


if __name__ == "__main__":
    main()
