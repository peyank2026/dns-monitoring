#!/usr/bin/env python3
"""
FastNetMon-style DDoS & DNS Anomaly Detector for DNS Monitoring Dashboard.
Pure Python 3 stdlib — zero external dependencies.

Detects:
  1. Volumetric QPS Flood (hard threshold + EMA baseline spike)
  2. NXDOMAIN / Water Torture Attack (high NXDOMAIN QPS + ratio)
  3. SERVFAIL / Upstream Exhaustion (high SERVFAIL QPS + ratio)
  4. Host Network RX Bandwidth Spike (Mbps)
  5. Active DNSdist Dynamic Blocks (via `dnsdist -c` showDynBlocks())
"""

from collections import deque
import json
import os
from pathlib import Path
import re
import threading
import time
from typing import Dict, List, Optional
import urllib.request

from top_collector import _run_dnsdist_cmd


def _env_float(name: str, default: float) -> float:
    try:
        return float(os.environ.get(name, str(default)))
    except ValueError:
        return default


DDOS_QPS_THRESHOLD = _env_float("DDOS_QPS_THRESHOLD", 15000.0)
DDOS_SPIKE_MULTIPLIER = _env_float("DDOS_SPIKE_MULTIPLIER", 3.0)
DDOS_MIN_SPIKE_QPS = _env_float("DDOS_MIN_SPIKE_QPS", 2500.0)
DDOS_WARMUP_SAMPLES = int(_env_float("DDOS_WARMUP_SAMPLES", 6.0))
DDOS_NXDOMAIN_PCT = _env_float("DDOS_NXDOMAIN_PCT", 35.0)
DDOS_MIN_NXDOMAIN_QPS = _env_float("DDOS_MIN_NXDOMAIN_QPS", 100.0)
DDOS_SERVFAIL_PCT = _env_float("DDOS_SERVFAIL_PCT", 20.0)
DDOS_MIN_SERVFAIL_QPS = _env_float("DDOS_MIN_SERVFAIL_QPS", 50.0)
DDOS_RX_MBPS_THRESHOLD = _env_float("DDOS_RX_MBPS_THRESHOLD", 500.0)
DDOS_ALERT_COOLDOWN_SEC = int(_env_float("DDOS_ALERT_COOLDOWN_SEC", 60.0))
DDOS_WEBHOOK_URL = os.environ.get("DDOS_WEBHOOK_URL", "").strip()
THREAT_STATUS_FILE = Path(os.environ.get("THREAT_STATUS_FILE", "/tmp/threat-intel-status.json"))


def parse_dynblocks(text: str) -> List[dict]:
    """Parse output of dnsdist `showDynBlocks()`."""
    blocks: List[dict] = []
    if not text:
        return blocks
    for raw in text.splitlines():
        line = raw.strip()
        if not line or line.startswith("What") or line.startswith("---"):
            continue
        # Typical format:
        # 192.0.2.55/32                 12    24510   Drop       Exceeded query rate
        parts = re.split(r"\s{2,}", line)
        if len(parts) >= 4:
            blocks.append({
                "target": parts[0],
                "seconds": parts[1],
                "blocks": parts[2],
                "action": parts[3],
                "reason": parts[4] if len(parts) > 4 else "",
            })
    return blocks


class DDoSDetector:
    """Real-time anomaly & DDoS detector inspired by FastNetMon."""

    def __init__(self, is_live_mode: bool):
        self.is_live_mode = is_live_mode
        self.lock = threading.Lock()
        self.ema_qps: Optional[float] = None
        self.ema_rx_mbps: Optional[float] = None
        self.warmup_count: int = 0
        self.status: str = "NORMAL"  # NORMAL | ELEVATED | ATTACK
        self.active_alerts: List[dict] = []
        self.incidents: deque = deque(maxlen=50)
        self.dyn_blocks: List[dict] = []
        self.dyn_blocks_error: Optional[str] = None
        self.dyn_blocks_updated: int = 0
        self.last_webhook_ts: float = 0.0
        self.last_incident_key: str = ""
        self.last_incident_ts: float = 0.0
        self.last_eval_ts: int = int(time.time())
        self.last_snapshot: dict = {
            "total_qps": 0.0,
            "nxdomain_qps": 0.0,
            "servfail_qps": 0.0,
            "refused_qps": 0.0,
            "rx_mbps": 0.0,
            "tx_mbps": 0.0,
        }

    def evaluate(self, nodes_latest: List[dict], host_latest: dict):
        """Evaluate current cluster & host metrics against thresholds and EMA baseline."""
        now = time.time()
        total_qps = 0.0
        nx_qps = 0.0
        sf_qps = 0.0
        ref_qps = 0.0

        alerts: List[dict] = []
        for item in nodes_latest:
            if not item.get("online"):
                continue
            lat = item.get("latest") or {}
            nq = float(lat.get("total_qps", 0.0) or 0.0)
            nnx = float(lat.get("nxdomain", 0.0) or 0.0)
            nsf = float(lat.get("servfail", 0.0) or 0.0)
            nref = float(lat.get("refused", 0.0) or 0.0)
            total_qps += nq
            nx_qps += nnx
            sf_qps += nsf
            ref_qps += nref

            if nq >= DDOS_QPS_THRESHOLD:
                alerts.append({
                    "id": f"node_qps_{item.get('id')}",
                    "severity": "critical",
                    "type": "VOLUMETRIC_QPS_FLOOD",
                    "node": item.get("name", item.get("id")),
                    "value": round(nq, 1),
                    "threshold": DDOS_QPS_THRESHOLD,
                    "message": f"Node {item.get('name')} QPS ({nq:.0f}) melewati batas {DDOS_QPS_THRESHOLD:.0f} QPS",
                })

        rx_mbps = float(host_latest.get("net_rx_mbps", 0.0) or 0.0)
        tx_mbps = float(host_latest.get("net_tx_mbps", 0.0) or 0.0)

        with self.lock:
            if total_qps > 0:
                self.warmup_count += 1
            in_warmup = self.warmup_count <= DDOS_WARMUP_SAMPLES

            if self.ema_qps is None or (in_warmup and total_qps > 0):
                if self.ema_qps is None:
                    self.ema_qps = total_qps if total_qps > 0 else None
                else:
                    self.ema_qps = 0.5 * self.ema_qps + 0.5 * total_qps
            if self.ema_rx_mbps is None:
                self.ema_rx_mbps = rx_mbps

            # 1. Cluster QPS spike vs EMA baseline (skip during initial warmup)
            if not in_warmup and total_qps >= DDOS_MIN_SPIKE_QPS and (self.ema_qps or 0.0) > 10.0:
                ratio = total_qps / self.ema_qps
                if ratio >= DDOS_SPIKE_MULTIPLIER:
                    alerts.append({
                        "id": "cluster_qps_spike",
                        "severity": "critical" if ratio >= DDOS_SPIKE_MULTIPLIER * 1.5 else "warning",
                        "type": "QPS_ANOMALY_SPIKE",
                        "node": "Cluster",
                        "value": round(total_qps, 1),
                        "threshold": round(self.ema_qps * DDOS_SPIKE_MULTIPLIER, 1),
                        "message": f"Lonjakan QPS cluster {ratio:.1f}x di atas baseline ({total_qps:.0f} vs EMA {self.ema_qps:.0f})",
                    })

            # 2. NXDOMAIN / Water Torture Flood
            if total_qps > 0 and nx_qps >= DDOS_MIN_NXDOMAIN_QPS:
                nx_pct = (nx_qps / total_qps) * 100.0
                if nx_pct >= DDOS_NXDOMAIN_PCT:
                    alerts.append({
                        "id": "nxdomain_flood",
                        "severity": "critical",
                        "type": "NXDOMAIN_WATER_TORTURE",
                        "node": "Cluster",
                        "value": round(nx_pct, 1),
                        "threshold": DDOS_NXDOMAIN_PCT,
                        "message": f"Indikasi Water Torture: NXDOMAIN {nx_pct:.1f}% ({nx_qps:.0f} QPS)",
                    })

            # 3. SERVFAIL / Upstream Exhaustion
            if total_qps > 0 and sf_qps >= DDOS_MIN_SERVFAIL_QPS:
                sf_pct = (sf_qps / total_qps) * 100.0
                if sf_pct >= DDOS_SERVFAIL_PCT:
                    alerts.append({
                        "id": "servfail_spike",
                        "severity": "warning",
                        "type": "SERVFAIL_EXHAUSTION",
                        "node": "Cluster",
                        "value": round(sf_pct, 1),
                        "threshold": DDOS_SERVFAIL_PCT,
                        "message": f"Lonjakan SERVFAIL {sf_pct:.1f}% ({sf_qps:.0f} QPS)",
                    })

            # 4. Host Network RX Spike
            if rx_mbps >= DDOS_RX_MBPS_THRESHOLD:
                alerts.append({
                    "id": "host_rx_flood",
                    "severity": "critical",
                    "type": "VOLUMETRIC_RX_BPS",
                    "node": "Host NIC",
                    "value": round(rx_mbps, 2),
                    "threshold": DDOS_RX_MBPS_THRESHOLD,
                    "message": f"Trafik RX host {rx_mbps:.1f} Mbps melewati batas {DDOS_RX_MBPS_THRESHOLD:.0f} Mbps",
                })

            has_crit = any(a["severity"] == "critical" for a in alerts)
            has_warn = any(a["severity"] == "warning" for a in alerts)
            new_status = "ATTACK" if has_crit else ("ELEVATED" if has_warn else "NORMAL")

            # Update EMA baseline during NORMAL state (and skip updating if already initialized as None)
            if new_status == "NORMAL" and not in_warmup:
                alpha = 0.08
                if self.ema_qps is not None:
                    self.ema_qps = (1.0 - alpha) * self.ema_qps + alpha * total_qps
                if self.ema_rx_mbps is not None:
                    self.ema_rx_mbps = (1.0 - alpha) * self.ema_rx_mbps + alpha * rx_mbps

            if alerts:
                inc_key = "|".join(sorted(a["id"] for a in alerts))
                if inc_key != self.last_incident_key or (now - self.last_incident_ts) >= DDOS_ALERT_COOLDOWN_SEC:
                    self.incidents.appendleft({
                        "ts": int(now),
                        "time_str": time.strftime("%Y-%m-%d %H:%M:%S"),
                        "severity": "critical" if has_crit else "warning",
                        "status": new_status,
                        "summary": "; ".join(a["message"] for a in alerts[:3]),
                        "total_qps": round(total_qps, 1),
                        "nxdomain_qps": round(nx_qps, 1),
                        "rx_mbps": round(rx_mbps, 2),
                    })
                    self.last_incident_key = inc_key
                    self.last_incident_ts = now
                    if DDOS_WEBHOOK_URL and (now - self.last_webhook_ts) >= DDOS_ALERT_COOLDOWN_SEC:
                        self.last_webhook_ts = now
                        payload = {
                            "status": new_status,
                            "time": time.strftime("%Y-%m-%d %H:%M:%S %Z"),
                            "alerts": alerts,
                            "total_qps": round(total_qps, 1),
                            "rx_mbps": round(rx_mbps, 2),
                        }
                        threading.Thread(target=self._send_webhook, args=(payload,), daemon=True).start()

            self.status = new_status
            self.active_alerts = alerts
            self.last_eval_ts = int(now)
            self.last_snapshot = {
                "total_qps": round(total_qps, 1),
                "nxdomain_qps": round(nx_qps, 1),
                "servfail_qps": round(sf_qps, 1),
                "refused_qps": round(ref_qps, 1),
                "rx_mbps": round(rx_mbps, 2),
                "tx_mbps": round(tx_mbps, 2),
            }

    def _send_webhook(self, payload: dict):
        try:
            req = urllib.request.Request(
                DDOS_WEBHOOK_URL,
                data=json.dumps(payload).encode("utf-8"),
                headers={"Content-Type": "application/json", "User-Agent": "dns-monitoring-ddos/1.0"},
                method="POST",
            )
            with urllib.request.urlopen(req, timeout=4.0):
                pass
        except Exception:
            pass

    def refresh_dynblocks(self):
        """Query `showDynBlocks()` from dnsdist console when running in live mode."""
        if not self.is_live_mode:
            with self.lock:
                self.dyn_blocks = []
                self.dyn_blocks_error = None
                self.dyn_blocks_updated = int(time.time())
            return

        out, err = _run_dnsdist_cmd("showDynBlocks()")
        with self.lock:
            self.dyn_blocks_updated = int(time.time())
            if err:
                self.dyn_blocks_error = err
            else:
                self.dyn_blocks_error = None
                self.dyn_blocks = parse_dynblocks(out or "")

    def get_payload(self, refresh_blocks: bool = False) -> dict:
        if refresh_blocks:
            self.refresh_dynblocks()
        threat_intel = None
        if THREAT_STATUS_FILE.exists():
            try:
                threat_intel = json.loads(THREAT_STATUS_FILE.read_text(encoding="utf-8"))
            except Exception:
                threat_intel = None
        with self.lock:
            return {
                "status": self.status,
                "updated_epoch": self.last_eval_ts,
                "baseline": {
                    "ema_qps": round(self.ema_qps or 0.0, 1),
                    "ema_rx_mbps": round(self.ema_rx_mbps or 0.0, 2),
                },
                "thresholds": {
                    "qps_hard": DDOS_QPS_THRESHOLD,
                    "spike_multiplier": DDOS_SPIKE_MULTIPLIER,
                    "nxdomain_pct": DDOS_NXDOMAIN_PCT,
                    "servfail_pct": DDOS_SERVFAIL_PCT,
                    "rx_mbps": DDOS_RX_MBPS_THRESHOLD,
                },
                "snapshot": dict(self.last_snapshot),
                "active_alerts": list(self.active_alerts),
                "incidents": list(self.incidents),
                "dyn_blocks": list(self.dyn_blocks),
                "dyn_blocks_error": self.dyn_blocks_error,
                "dyn_blocks_updated": self.dyn_blocks_updated,
                "threat_intel": threat_intel,
            }
