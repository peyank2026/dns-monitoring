#!/bin/bash
set -euo pipefail

RRD_DIR="/var/lib/unbound-rrd"
IMG_DIR="/var/lib/unbound-graph"
mkdir -p "$RRD_DIR" "$IMG_DIR"

NODES=("dnsdist1" "unbound1" "unbound2" "bind1" "bind2")

for ID in "${NODES[@]}"; do
    if [ ! -f "$RRD_DIR/${ID}-cache.rrd" ]; then
        rrdtool create "$RRD_DIR/${ID}-cache.rrd" --step 300 \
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
        echo "[ok] Dibuat: ${ID}-cache.rrd"
    fi

    if [ ! -f "$RRD_DIR/${ID}-rcode.rrd" ]; then
        rrdtool create "$RRD_DIR/${ID}-rcode.rrd" --step 300 \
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
        echo "[ok] Dibuat: ${ID}-rcode.rrd"
    fi

    if [ ! -f "$RRD_DIR/${ID}-extra.rrd" ]; then
        rrdtool create "$RRD_DIR/${ID}-extra.rrd" --step 300 \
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
        echo "[ok] Dibuat: ${ID}-extra.rrd"
    fi
done

if [ ! -f "$RRD_DIR/system-ram.rrd" ]; then
    rrdtool create "$RRD_DIR/system-ram.rrd" --step 300 \
        DS:used:GAUGE:600:0:U \
        DS:cached:GAUGE:600:0:U \
        DS:free:GAUGE:600:0:U \
        RRA:AVERAGE:0.5:1:576 \
        RRA:AVERAGE:0.5:3:672 \
        RRA:AVERAGE:0.5:12:744 \
        RRA:AVERAGE:0.5:72:1460 \
        RRA:MAX:0.5:1:576 \
        RRA:MAX:0.5:3:672 \
        RRA:MAX:0.5:12:744 \
        RRA:MAX:0.5:72:1460
    echo "[ok] Dibuat: system-ram.rrd"
fi

if [ ! -f "$RRD_DIR/system-cpu.rrd" ]; then
    rrdtool create "$RRD_DIR/system-cpu.rrd" --step 300 \
        DS:usage:GAUGE:600:0:100 \
        DS:load:GAUGE:600:0:U \
        RRA:AVERAGE:0.5:1:576 \
        RRA:AVERAGE:0.5:3:672 \
        RRA:AVERAGE:0.5:12:744 \
        RRA:AVERAGE:0.5:72:1460 \
        RRA:MAX:0.5:1:576 \
        RRA:MAX:0.5:3:672 \
        RRA:MAX:0.5:12:744 \
        RRA:MAX:0.5:72:1460
    echo "[ok] Dibuat: system-cpu.rrd"
fi

if [ ! -f "$RRD_DIR/system-net.rrd" ]; then
    rrdtool create "$RRD_DIR/system-net.rrd" --step 300 \
        DS:rx:DERIVE:600:0:U \
        DS:tx:DERIVE:600:0:U \
        RRA:AVERAGE:0.5:1:576 \
        RRA:AVERAGE:0.5:3:672 \
        RRA:AVERAGE:0.5:12:744 \
        RRA:AVERAGE:0.5:72:1460 \
        RRA:MAX:0.5:1:576 \
        RRA:MAX:0.5:3:672 \
        RRA:MAX:0.5:12:744 \
        RRA:MAX:0.5:72:1460
    echo "[ok] Dibuat: system-net.rrd"
fi

if id www-data >/dev/null 2>&1; then
    chown -R www-data:www-data "$IMG_DIR"
fi

echo "[done] Semua database RRD siap di $RRD_DIR"
