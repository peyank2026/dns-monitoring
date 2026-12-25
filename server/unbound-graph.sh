#!/bin/bash
set -u

# Cegah tumpang tindih eksekusi cron
LOCK_FILE="/tmp/unbound-graph.lock"
if command -v flock >/dev/null 2>&1; then
    exec 9>"$LOCK_FILE"
    if ! flock -n 9; then
        echo "[warn] unbound-graph.sh masih berjalan, melewati siklus ini." >&2
        exit 0
    fi
fi

export LC_ALL=C
export PATH="/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin"
UNBOUND_CONTROL="$(command -v unbound-control || echo /usr/sbin/unbound-control)"

RRD_DIR="${RRD_DIR:-/var/lib/unbound-rrd}"
IMG_DIR="${IMG_DIR:-/var/lib/unbound-graph}"
mkdir -p "$RRD_DIR" "$IMG_DIR"

# API Key & auth token (dapat di-override lewat environment variable)
# Contoh: /etc/default/unbound-graph di-source sebelum cron dijalankan
if [ -r /etc/default/unbound-graph ]; then
    # shellcheck disable=SC1091
    . /etc/default/unbound-graph
fi
DNSDIST_API_KEY="${DNSDIST_API_KEY:-GantiAPIKeyKuat}"
DNS_AGENT_TOKEN="${DNS_AGENT_TOKEN:-}"

if [ "$DNSDIST_API_KEY" = "GantiAPIKeyKuat" ]; then
    echo "[warn] DNSDIST_API_KEY masih menggunakan placeholder default. Set di /etc/default/unbound-graph." >&2
fi

# Daftar DNS Server: "ID|SOURCE_URL|LABEL_JUDUL"
# Gunakan 'local' untuk Unbound lokal, atau awali 'dnsdist:' untuk API dnsdist
DNS_SERVERS=(
    "dnsdist1|dnsdist:http://127.0.0.1:8083/api/v1/servers/localhost/statistics|DNSdist 1 - Packet Cache"
    "unbound1|local|DNS 1 - Unbound Lokal"
    "unbound2|http://160.22.6.39:9100|DNS 2 - Unbound Remote"
    "bind1|http://160.22.6.29:9100|DNS 3 - BIND9 Remote"
    "bind2|http://160.22.6.30:9100|DNS 4 - BIND9 Remote"
)

COMMON_OPTS=(
    --width 750 --height 240
    --color BACK#1e1e1e
    --color CANVAS#252526
    --color SHADEA#333333
    --color SHADEB#333333
    --color GRID#333333
    --color MGRID#4b5563
    --color FONT#e0e0e0
    --color AXIS#6b7280
    --color FRAME#374151
    --border 1
    --lower-limit 0
)

# Pastikan RRD tambahan tersedia tanpa mengganggu RRD lama
ensure_base_rrds() {
    local id="$1"
    if [ ! -f "$RRD_DIR/${id}-cache.rrd" ]; then
        rrdtool create "$RRD_DIR/${id}-cache.rrd" --step 300 \
            DS:hits:DERIVE:600:0:U \
            DS:miss:DERIVE:600:0:U \
            RRA:AVERAGE:0.5:1:576 \
            RRA:AVERAGE:0.5:3:672 \
            RRA:AVERAGE:0.5:12:744 \
            RRA:AVERAGE:0.5:72:1460 \
            RRA:MAX:0.5:1:576 \
            RRA:MAX:0.5:3:672 \
            RRA:MAX:0.5:12:744 \
            RRA:MAX:0.5:72:1460
    fi
    if [ ! -f "$RRD_DIR/${id}-rcode.rrd" ]; then
        rrdtool create "$RRD_DIR/${id}-rcode.rrd" --step 300 \
            DS:noerror:DERIVE:600:0:U \
            DS:nxdomain:DERIVE:600:0:U \
            DS:servfail:DERIVE:600:0:U \
            RRA:AVERAGE:0.5:1:576 \
            RRA:AVERAGE:0.5:3:672 \
            RRA:AVERAGE:0.5:12:744 \
            RRA:AVERAGE:0.5:72:1460 \
            RRA:MAX:0.5:1:576 \
            RRA:MAX:0.5:3:672 \
            RRA:MAX:0.5:12:744 \
            RRA:MAX:0.5:72:1460
    fi
}

ensure_extra_rrd() {
    local id="$1"
    local file="$RRD_DIR/${id}-extra.rrd"
    if [ ! -f "$file" ]; then
        rrdtool create "$file" --step 300 \
            DS:prefetch:DERIVE:600:0:U \
            DS:expired:DERIVE:600:0:U \
            DS:refused:DERIVE:600:0:U \
            DS:bogus:DERIVE:600:0:U \
            DS:rtt_ms:GAUGE:600:0:U \
            DS:mem_rrset:GAUGE:600:0:U \
            DS:mem_msg:GAUGE:600:0:U \
            RRA:AVERAGE:0.5:1:576 \
            RRA:AVERAGE:0.5:3:672 \
            RRA:AVERAGE:0.5:12:744 \
            RRA:AVERAGE:0.5:72:1460 \
            RRA:MAX:0.5:1:576 \
            RRA:MAX:0.5:3:672 \
            RRA:MAX:0.5:12:744 \
            RRA:MAX:0.5:72:1460
    fi
}

# Baca CPU % akurat dari /proc/stat (tanpa top -bn1)
read_cpu_usage() {
    python3 - <<'PY'
import time
def snap():
    with open("/proc/stat", "r") as f:
        for line in f:
            if line.startswith("cpu "):
                n = [int(x) for x in line.split()[1:]]
                while len(n) < 8:
                    n.append(0)
                return n
    return [0]*8
try:
    a = snap()
    time.sleep(0.2)
    b = snap()
    d = [y - x for x, y in zip(a, b)]
    total = sum(d) or 1
    idle = d[3] + d[4]
    print(f"{max(0.0, min(100.0, (total - idle) / total * 100.0)):.2f}")
except Exception:
    print("U")
PY
}

# Sample CPU & RAM host lokal sekali di awal (dipakai unbound1, dnsdist1, & system)
HOST_CPU_PCT=$(read_cpu_usage)
HOST_RAM_USED_MB=$(free -m | awk '/^Mem:/ {print $3}')
HOST_RAM_TOTAL_MB=$(free -m | awk '/^Mem:/ {print $2}')
HOST_RAM_PCT=$(python3 - "$HOST_RAM_USED_MB" "$HOST_RAM_TOTAL_MB" <<'PY'
import sys
try:
    u, t = float(sys.argv[1]), float(sys.argv[2])
    print(f"{(u / t * 100.0):.1f}" if t > 0 else "U")
except Exception:
    print("U")
PY
)

# Buffer status untuk ringkasan JSON opsional
STATUS_TMP=$(mktemp)
trap 'rm -f "$STATUS_TMP"' EXIT
echo "[]" > "$STATUS_TMP"

for ITEM in "${DNS_SERVERS[@]}"; do
    IFS="|" read -r ID SRC TITLE <<< "$ITEM"
    ensure_base_rrds "$ID"
    ensure_extra_rrd "$ID"

    HITS="U"; MISS="U"; NOERROR="U"; NXDOMAIN="U"; SERVFAIL="U"
    PREFETCH="U"; EXPIRED="U"; REFUSED="U"; BOGUS="U"
    RTT_MS="U"; MEM_RRSET="U"; MEM_MSG="U"
    UPTIME_SEC="U"; CPU_PCT="U"; RAM_PCT="U"; RAM_USED_MB="U"; RAM_TOTAL_MB="U"
    ONLINE="false"

    if [ "$SRC" == "local" ]; then
        if STATS=$("$UNBOUND_CONTROL" stats_noreset 2>/dev/null) && [ -n "$STATS" ]; then
            read -r HITS MISS NOERROR NXDOMAIN SERVFAIL PREFETCH EXPIRED REFUSED BOGUS RTT_MS MEM_RRSET MEM_MSG UPTIME_SEC <<< $(RAW_STATS="$STATS" python3 - <<'PY'
import os
raw = {}
for line in os.environ.get("RAW_STATS", "").splitlines():
    if "=" in line:
        k, v = line.split("=", 1)
        raw[k.strip()] = v.strip()

def gi(k):
    try:
        return int(round(float(raw.get(k, 0))))
    except Exception:
        return 0

def gf(k):
    try:
        return float(raw.get(k, 0.0))
    except Exception:
        return 0.0

print(
    gi("total.num.cachehits"),
    gi("total.num.cachemiss"),
    gi("num.answer.rcode.NOERROR"),
    gi("num.answer.rcode.NXDOMAIN"),
    gi("num.answer.rcode.SERVFAIL"),
    gi("total.num.prefetch"),
    gi("total.num.expired"),
    gi("num.answer.rcode.REFUSED"),
    gi("num.answer.bogus"),
    f"{gf('total.recursion.time.avg') * 1000.0:.2f}",
    gi("mem.cache.rrset"),
    gi("mem.cache.message"),
    gi("time.up"),
)
PY
)
            CPU_PCT="$HOST_CPU_PCT"
            RAM_PCT="$HOST_RAM_PCT"
            RAM_USED_MB="$HOST_RAM_USED_MB"
            RAM_TOTAL_MB="$HOST_RAM_TOTAL_MB"
            ONLINE="true"
        else
            echo "[warn] Gagal membaca unbound-control stats_noreset untuk $ID" >&2
        fi
    elif [[ "$SRC" == dnsdist:* ]]; then
        URL="${SRC#dnsdist:}"
        JSON=$(curl -sf --max-time 5 -H "X-API-Key: ${DNSDIST_API_KEY}" "$URL" 2>/dev/null || true)
        if [ -n "$JSON" ]; then
            PARSED=$(RAW_JSON="$JSON" python3 - <<'PY'
import json, os, sys
try:
    arr = json.loads(os.environ.get("RAW_JSON", ""))
    if not isinstance(arr, list):
        print("ERR")
        sys.exit(0)
    m = {item.get("name"): item.get("value") for item in arr if isinstance(item, dict)}
except Exception:
    print("ERR")
    sys.exit(0)

def gi(*keys):
    for k in keys:
        if k in m and m[k] is not None:
            try:
                return int(round(float(m[k])))
            except Exception:
                return "U"
    return "U"

def sum_i(*keys):
    found = False
    total = 0
    for k in keys:
        if k in m and m[k] is not None:
            try:
                total += int(round(float(m[k])))
                found = True
            except Exception:
                pass
    return total if found else "U"

rtt_us = m.get("latency-avg100")
try:
    rtt_ms = f"{float(rtt_us) / 1000.0:.2f}" if rtt_us is not None else "U"
except Exception:
    rtt_ms = "U"

print(
    gi("cache-hits"),
    gi("cache-misses"),
    gi("frontend-noerror", "noerror-responses"),
    gi("frontend-nxdomain", "nxdomain-responses"),
    gi("frontend-servfail", "servfail-responses"),
    "U",
    "U",
    sum_i("rule-drop", "acl-drops", "rule-refused", "drops"),
    "U",
    rtt_ms,
    gi("real-memory-usage"),
    "U",
    gi("uptime"),
)
PY
)
            if [ "$PARSED" != "ERR" ] && [ -n "$PARSED" ]; then
                read -r HITS MISS NOERROR NXDOMAIN SERVFAIL PREFETCH EXPIRED REFUSED BOGUS RTT_MS MEM_RRSET MEM_MSG UPTIME_SEC <<< "$PARSED"
                CPU_PCT="$HOST_CPU_PCT"
                RAM_PCT="$HOST_RAM_PCT"
                RAM_USED_MB="$HOST_RAM_USED_MB"
                RAM_TOTAL_MB="$HOST_RAM_TOTAL_MB"
                ONLINE="true"
            else
                echo "[warn] JSON dnsdist tidak valid dari $ID ($URL)" >&2
            fi
        else
            echo "[warn] API dnsdist $ID tidak dapat dihubungi ($URL)" >&2
        fi
    else
        CURL_ARGS=(-sf --max-time 5)
        if [ -n "$DNS_AGENT_TOKEN" ]; then
            CURL_ARGS+=(-H "X-Auth-Token: ${DNS_AGENT_TOKEN}")
        fi
        JSON=$(curl "${CURL_ARGS[@]}" "$SRC" 2>/dev/null || true)
        if [ -n "$JSON" ]; then
            PARSED=$(RAW_JSON="$JSON" python3 - <<'PY'
import json, os, sys
try:
    d = json.loads(os.environ.get("RAW_JSON", ""))
except Exception:
    print("ERR")
    sys.exit(0)

# Kompatibel dengan format agent lama (flat) maupun format v2 (nested)
c = d.get("cache", d) if isinstance(d.get("cache"), dict) else d
l = d.get("latency", d) if isinstance(d.get("latency"), dict) else d
r = d.get("rcode", d) if isinstance(d.get("rcode"), dict) else d
s = d.get("dnssec", d) if isinstance(d.get("dnssec"), dict) else d
sys_info = d.get("system", d) if isinstance(d.get("system"), dict) else d

def gi(obj, *keys):
    for k in keys:
        if k in obj and obj[k] is not None:
            try:
                return int(round(float(obj[k])))
            except Exception:
                return "U"
    return "U"

def gf(obj, *keys):
    for k in keys:
        if k in obj and obj[k] is not None:
            try:
                return f"{float(obj[k]):.2f}"
            except Exception:
                return "U"
    return "U"

print(
    gi(c, "hits"),
    gi(c, "miss"),
    gi(r, "noerror"),
    gi(r, "nxdomain"),
    gi(r, "servfail"),
    gi(c, "prefetch"),
    gi(c, "expired_served", "expired"),
    gi(r, "refused"),
    gi(s, "bogus"),
    gf(l, "recursion_avg_ms", "rtt_ms"),
    gi(c, "mem_rrset_bytes", "mem_rrset"),
    gi(c, "mem_msg_bytes", "mem_msg"),
    gi(d, "uptime_sec", "uptime"),
    gf(sys_info, "cpu_pct"),
    gf(sys_info, "ram_pct"),
    gi(sys_info, "ram_used_mb"),
    gi(sys_info, "ram_total_mb"),
)
PY
)
            if [ "$PARSED" != "ERR" ] && [ -n "$PARSED" ]; then
                read -r HITS MISS NOERROR NXDOMAIN SERVFAIL PREFETCH EXPIRED REFUSED BOGUS RTT_MS MEM_RRSET MEM_MSG UPTIME_SEC CPU_PCT RAM_PCT RAM_USED_MB RAM_TOTAL_MB <<< "$PARSED"
                ONLINE="true"
            else
                echo "[warn] JSON tidak valid dari $ID ($SRC)" >&2
            fi
        else
            echo "[warn] Agent $ID tidak dapat dihubungi ($SRC)" >&2
        fi
    fi

    # Update RRD lama & RRD tambahan
    [ -f "$RRD_DIR/${ID}-cache.rrd" ] && rrdtool update "$RRD_DIR/${ID}-cache.rrd" "N:${HITS}:${MISS}"
    [ -f "$RRD_DIR/${ID}-rcode.rrd" ] && rrdtool update "$RRD_DIR/${ID}-rcode.rrd" "N:${NOERROR}:${NXDOMAIN}:${SERVFAIL}"
    rrdtool update "$RRD_DIR/${ID}-extra.rrd" "N:${PREFETCH}:${EXPIRED}:${REFUSED}:${BOGUS}:${RTT_MS}:${MEM_RRSET}:${MEM_MSG}"

    # Simpan ringkasan untuk status.json
    python3 - "$STATUS_TMP" "$ID" "$TITLE" "$SRC" "$ONLINE" "$HITS" "$MISS" "$SERVFAIL" "$RTT_MS" "$UPTIME_SEC" "$CPU_PCT" "$RAM_PCT" "$RAM_USED_MB" "$RAM_TOTAL_MB" <<'PY'
import json, sys
path, nid, title, src, online, hits, miss, sf, rtt, up, cpu, rp, ru, rt = sys.argv[1:]
def to_num(v):
    try:
        return float(v)
    except Exception:
        return None
h, m = to_num(hits), to_num(miss)
ratio = round(h / (h + m) * 100.0, 2) if (h is not None and m is not None and (h + m) > 0) else None
with open(path, "r") as f:
    arr = json.load(f)
arr.append({
    "id": nid,
    "title": title,
    "source": src,
    "online": online == "true",
    "hits": h,
    "miss": m,
    "hit_ratio_pct": ratio,
    "servfail": to_num(sf),
    "rtt_ms": to_num(rtt),
    "uptime_sec": to_num(up),
    "cpu_pct": to_num(cpu),
    "ram_pct": to_num(rp),
    "ram_used_mb": to_num(ru),
    "ram_total_mb": to_num(rt),
})
with open(path, "w") as f:
    json.dump(arr, f, indent=2)
PY

    for P_INFO in "daily|-24h|24 Jam" "weekly|-7d|7 Hari" "monthly|-30d|30 Hari"; do
        IFS="|" read -r PERIOD START LABEL <<< "$P_INFO"

        # 1. Grafik Cache Hit vs Miss + Total QPS + Hit Ratio di legenda
        if [ -f "$RRD_DIR/${ID}-cache.rrd" ]; then
            rrdtool graph "$IMG_DIR/${ID}-cache-${PERIOD}.png" \
              "${COMMON_OPTS[@]}" \
              --start "$START" --title "$TITLE - Cache Hit vs Miss ($LABEL)" \
              --vertical-label "Queries / detik" \
              "DEF:hits=$RRD_DIR/${ID}-cache.rrd:hits:AVERAGE" \
              "DEF:miss=$RRD_DIR/${ID}-cache.rrd:miss:AVERAGE" \
              "CDEF:total=hits,miss,+" \
              "CDEF:ratio=total,0,EQ,0,hits,total,/,100,*,IF" \
              "AREA:hits#2ecc71cc:Cache Hit  " \
              "GPRINT:hits:LAST:Cur\: %6.2lf" \
              "GPRINT:hits:AVERAGE:Avg\: %6.2lf" \
              "GPRINT:hits:MAX:Max\: %6.2lf\n" \
              "STACK:miss#e74c3ccc:Cache Miss " \
              "GPRINT:miss:LAST:Cur\: %6.2lf" \
              "GPRINT:miss:AVERAGE:Avg\: %6.2lf" \
              "GPRINT:miss:MAX:Max\: %6.2lf\n" \
              "LINE1:total#38bdf8:Total QPS  " \
              "GPRINT:total:LAST:Cur\: %6.2lf" \
              "GPRINT:total:AVERAGE:Avg\: %6.2lf" \
              "GPRINT:total:MAX:Max\: %6.2lf\n" \
              "GPRINT:ratio:LAST:Hit Ratio  Cur\: %5.1lf%%" \
              "GPRINT:ratio:AVERAGE:Avg\: %5.1lf%%" \
              "GPRINT:ratio:MAX:Max\: %5.1lf%%\n" > /dev/null

            # 2. Grafik Khusus Cache Hit Ratio (%)
            rrdtool graph "$IMG_DIR/${ID}-hitratio-${PERIOD}.png" \
              "${COMMON_OPTS[@]}" --upper-limit 100 --rigid \
              --start "$START" --title "$TITLE - Cache Hit Ratio % ($LABEL)" \
              --vertical-label "Persen (%)" \
              "DEF:hits=$RRD_DIR/${ID}-cache.rrd:hits:AVERAGE" \
              "DEF:miss=$RRD_DIR/${ID}-cache.rrd:miss:AVERAGE" \
              "CDEF:total=hits,miss,+" \
              "CDEF:ratio=total,0,EQ,UNKN,hits,total,/,100,*,IF" \
              "AREA:ratio#38bdf844" \
              "LINE2:ratio#38bdf8:Hit Ratio (%)" \
              "GPRINT:ratio:LAST:Cur\: %5.2lf%%" \
              "GPRINT:ratio:AVERAGE:Avg\: %5.2lf%%" \
              "GPRINT:ratio:MAX:Max\: %5.2lf%%\n" > /dev/null
        fi

        # 3. Grafik RCODE & Blokir (+ REFUSED & DNSSEC Bogus)
        if [ -f "$RRD_DIR/${ID}-rcode.rrd" ]; then
            rrdtool graph "$IMG_DIR/${ID}-rcode-${PERIOD}.png" \
              "${COMMON_OPTS[@]}" \
              --start "$START" --title "$TITLE - Responses & Blokir ($LABEL)" \
              --vertical-label "Responses / detik" \
              "DEF:noerror=$RRD_DIR/${ID}-rcode.rrd:noerror:AVERAGE" \
              "DEF:nxdomain=$RRD_DIR/${ID}-rcode.rrd:nxdomain:AVERAGE" \
              "DEF:servfail=$RRD_DIR/${ID}-rcode.rrd:servfail:AVERAGE" \
              "DEF:refused=$RRD_DIR/${ID}-extra.rrd:refused:AVERAGE" \
              "DEF:bogus=$RRD_DIR/${ID}-extra.rrd:bogus:AVERAGE" \
              "LINE2:noerror#3498db:NOERROR (Sukses) " \
              "GPRINT:noerror:LAST:Cur\: %6.2lf" \
              "GPRINT:noerror:AVERAGE:Avg\: %6.2lf" \
              "GPRINT:noerror:MAX:Max\: %6.2lf\n" \
              "AREA:nxdomain#f39c12bb:NXDOMAIN (Blokir)" \
              "GPRINT:nxdomain:LAST:Cur\: %6.2lf" \
              "GPRINT:nxdomain:AVERAGE:Avg\: %6.2lf" \
              "GPRINT:nxdomain:MAX:Max\: %6.2lf\n" \
              "LINE2:servfail#9b59b6:SERVFAIL (Error) " \
              "GPRINT:servfail:LAST:Cur\: %6.2lf" \
              "GPRINT:servfail:AVERAGE:Avg\: %6.2lf" \
              "GPRINT:servfail:MAX:Max\: %6.2lf\n" \
              "LINE1.5:refused#f43f5e:REFUSED          " \
              "GPRINT:refused:AVERAGE:Avg\: %6.2lf" \
              "GPRINT:refused:MAX:Max\: %6.2lf\n" \
              "LINE1.5:bogus#ef4444:DNSSEC Bogus     " \
              "GPRINT:bogus:AVERAGE:Avg\: %6.2lf" \
              "GPRINT:bogus:MAX:Max\: %6.2lf\n" > /dev/null
        fi

        # 4. Grafik Prefetch & Serve Expired
        rrdtool graph "$IMG_DIR/${ID}-efficiency-${PERIOD}.png" \
          "${COMMON_OPTS[@]}" \
          --start "$START" --title "$TITLE - Prefetch & Serve Expired ($LABEL)" \
          --vertical-label "Events / detik" \
          "DEF:pf=$RRD_DIR/${ID}-extra.rrd:prefetch:AVERAGE" \
          "DEF:exp=$RRD_DIR/${ID}-extra.rrd:expired:AVERAGE" \
          "LINE2:pf#06b6d4:Prefetch      " \
          "GPRINT:pf:LAST:Cur\: %6.2lf" \
          "GPRINT:pf:AVERAGE:Avg\: %6.2lf" \
          "GPRINT:pf:MAX:Max\: %6.2lf\n" \
          "LINE2:exp#f59e0b:Serve Expired " \
          "GPRINT:exp:LAST:Cur\: %6.2lf" \
          "GPRINT:exp:AVERAGE:Avg\: %6.2lf" \
          "GPRINT:exp:MAX:Max\: %6.2lf\n" > /dev/null

        # 5. Grafik Recursion Latency (ms) & Cache Memory
        rrdtool graph "$IMG_DIR/${ID}-latency-${PERIOD}.png" \
          "${COMMON_OPTS[@]}" \
          --start "$START" --title "$TITLE - Recursion Latency ($LABEL)" \
          --vertical-label "Milidetik (ms)" \
          "DEF:rtt=$RRD_DIR/${ID}-extra.rrd:rtt_ms:AVERAGE" \
          "AREA:rtt#6366f144" \
          "LINE2:rtt#818cf8:RTT Avg (ms) " \
          "GPRINT:rtt:LAST:Cur\: %6.2lf ms" \
          "GPRINT:rtt:AVERAGE:Avg\: %6.2lf ms" \
          "GPRINT:rtt:MAX:Max\: %6.2lf ms\n" > /dev/null

        if [[ "$SRC" == dnsdist:* ]]; then
            MEM_TITLE="$TITLE - Process / Cache Memory ($LABEL)"
            MEM_LABEL="Process Mem   "
        else
            MEM_TITLE="$TITLE - Cache Memory Usage ($LABEL)"
            MEM_LABEL="RRset Cache   "
        fi
        rrdtool graph "$IMG_DIR/${ID}-mem-${PERIOD}.png" \
          "${COMMON_OPTS[@]}" --base 1024 \
          --start "$START" --title "$MEM_TITLE" \
          --vertical-label "Bytes" \
          "DEF:rrset=$RRD_DIR/${ID}-extra.rrd:mem_rrset:AVERAGE" \
          "DEF:msg=$RRD_DIR/${ID}-extra.rrd:mem_msg:AVERAGE" \
          "AREA:rrset#3b82f6bb:${MEM_LABEL}" \
          "GPRINT:rrset:LAST:Cur\: %6.2lf %sB" \
          "GPRINT:rrset:MAX:Max\: %6.2lf %sB\n" \
          "STACK:msg#8b5cf6bb:Message Cache " \
          "GPRINT:msg:LAST:Cur\: %6.2lf %sB" \
          "GPRINT:msg:MAX:Max\: %6.2lf %sB\n" > /dev/null
    done
done

# Update RAM, CPU, & Network Server Utama
NET_IF=$(ip route get 1.1.1.1 2>/dev/null | awk '{for(i=1;i<=NF;i++) if($i=="dev") print $(i+1); exit}')
if [ -z "$NET_IF" ]; then
    NET_IF=$(ip route show default 2>/dev/null | awk '/default/ {print $5; exit}')
fi

RAM_USED=$(free -m | awk '/^Mem:/ {print $3}')
RAM_CACHED=$(free -m | awk '/^Mem:/ {print $6}')
RAM_FREE=$(free -m | awk '/^Mem:/ {print $4}')
CPU_USAGE="$HOST_CPU_PCT"
CPU_LOAD=$(awk '{print $1}' /proc/loadavg)
if [ -n "$NET_IF" ] && [ -r "/sys/class/net/$NET_IF/statistics/rx_bytes" ]; then
    RX_BYTES=$(cat "/sys/class/net/$NET_IF/statistics/rx_bytes" 2>/dev/null || echo U)
    TX_BYTES=$(cat "/sys/class/net/$NET_IF/statistics/tx_bytes" 2>/dev/null || echo U)
else
    RX_BYTES="U"; TX_BYTES="U"
fi

[ -f "$RRD_DIR/system-ram.rrd" ] && rrdtool update "$RRD_DIR/system-ram.rrd" "N:${RAM_USED}:${RAM_CACHED}:${RAM_FREE}"
[ -f "$RRD_DIR/system-cpu.rrd" ] && rrdtool update "$RRD_DIR/system-cpu.rrd" "N:${CPU_USAGE}:${CPU_LOAD}"
[ -f "$RRD_DIR/system-net.rrd" ] && rrdtool update "$RRD_DIR/system-net.rrd" "N:${RX_BYTES}:${TX_BYTES}"

for P_INFO in "daily|-24h|24 Jam" "weekly|-7d|7 Hari" "monthly|-30d|30 Hari"; do
    IFS="|" read -r PERIOD START LABEL <<< "$P_INFO"

    [ -f "$RRD_DIR/system-ram.rrd" ] && rrdtool graph "$IMG_DIR/ram-${PERIOD}.png" \
      "${COMMON_OPTS[@]}" \
      --start "$START" --title "Server Utama - Memory Usage ($LABEL)" \
      --vertical-label "Megabytes (MB)" \
      "DEF:used=$RRD_DIR/system-ram.rrd:used:AVERAGE" \
      "DEF:cached=$RRD_DIR/system-ram.rrd:cached:AVERAGE" \
      "DEF:free=$RRD_DIR/system-ram.rrd:free:AVERAGE" \
      "AREA:used#e67e22:RAM Used  " "GPRINT:used:LAST:Cur\: %6.0lf MB" "GPRINT:used:AVERAGE:Avg\: %6.0lf MB" "GPRINT:used:MAX:Max\: %6.0lf MB\n" \
      "STACK:cached#3498db:Buff/Cache" "GPRINT:cached:LAST:Cur\: %6.0lf MB" "GPRINT:cached:AVERAGE:Avg\: %6.0lf MB" "GPRINT:cached:MAX:Max\: %6.0lf MB\n" \
      "LINE1:free#2ecc71:RAM Free  " "GPRINT:free:LAST:Cur\: %6.0lf MB" "GPRINT:free:AVERAGE:Avg\: %6.0lf MB" "GPRINT:free:MAX:Max\: %6.0lf MB\n" > /dev/null

    [ -f "$RRD_DIR/system-cpu.rrd" ] && rrdtool graph "$IMG_DIR/cpu-${PERIOD}.png" \
      "${COMMON_OPTS[@]}" \
      --start "$START" --title "Server Utama - CPU Usage & Load ($LABEL)" \
      --vertical-label "Persentase (%) / Load" \
      "DEF:usage=$RRD_DIR/system-cpu.rrd:usage:AVERAGE" \
      "DEF:load=$RRD_DIR/system-cpu.rrd:load:AVERAGE" \
      "AREA:usage#1abc9c:CPU Usage (%)" "GPRINT:usage:LAST:Cur\: %5.1lf%%" "GPRINT:usage:AVERAGE:Avg\: %5.1lf%%" "GPRINT:usage:MAX:Max\: %5.1lf%%\n" \
      "LINE2:load#e74c3c:Load Avg (1m)" "GPRINT:load:LAST:Cur\: %5.2lf" "GPRINT:load:AVERAGE:Avg\: %5.2lf" "GPRINT:load:MAX:Max\: %5.2lf\n" > /dev/null

    [ -f "$RRD_DIR/system-net.rrd" ] && rrdtool graph "$IMG_DIR/net-${PERIOD}.png" \
      "${COMMON_OPTS[@]}" \
      --start "$START" --title "Server Utama - Network Traffic ${NET_IF:-auto} ($LABEL)" \
      --vertical-label "Bits / detik" \
      "DEF:rx_bytes=$RRD_DIR/system-net.rrd:rx:AVERAGE" \
      "DEF:tx_bytes=$RRD_DIR/system-net.rrd:tx:AVERAGE" \
      "CDEF:rx_bits=rx_bytes,8,*" "CDEF:tx_bits=tx_bytes,8,*" \
      "AREA:rx_bits#2ecc71:RX (In)  " "GPRINT:rx_bits:LAST:Cur\: %6.2lf %sbps" "GPRINT:rx_bits:AVERAGE:Avg\: %6.2lf %sbps" "GPRINT:rx_bits:MAX:Max\: %6.2lf %sbps\n" \
      "LINE2:tx_bits#3498db:TX (Out) " "GPRINT:tx_bits:LAST:Cur\: %6.2lf %sbps" "GPRINT:tx_bits:AVERAGE:Avg\: %6.2lf %sbps" "GPRINT:tx_bits:MAX:Max\: %6.2lf %sbps\n" > /dev/null
done

# Simpan status.json untuk dashboard
python3 - "$STATUS_TMP" "$IMG_DIR/status.json" <<'PY'
import json, sys, time
src, dst = sys.argv[1], sys.argv[2]
with open(src, "r") as f:
    nodes = json.load(f)
with open(dst, "w") as f:
    json.dump({
        "updated_epoch": int(time.time()),
        "updated_at": time.strftime("%Y-%m-%d %H:%M:%S %Z"),
        "nodes": nodes,
    }, f, indent=2)
PY

if id www-data >/dev/null 2>&1; then
    chown -R www-data:www-data "$IMG_DIR"
fi