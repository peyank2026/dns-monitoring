# =============================================================================
# MikroTik RouterOS (v7) Blackhole & DDoS Drop Setup
# Jalankan di terminal MikroTik (atau sesuaikan IP/subnet terlebih dahulu).
# =============================================================================

# --- OPSI A: Firewall Raw Drop (Ringan, tidak membebani connection tracking) ---
# Traffic dari/ke IP di address-list "ddos_blackhole" langsung di-drop di PREROUTING RAW.
/ip firewall raw
add chain=prerouting src-address-list=ddos_blackhole action=drop comment="FastNetMon/DDoS Blackhole SRC"
add chain=prerouting dst-address-list=ddos_blackhole action=drop comment="FastNetMon/DDoS Blackhole DST"

# --- OPSI B: Null-Route / Blackhole Route (/ip/route) ---
# Jika pakai BGP RTBH (FastNetMon/ExaBGP/GoBGP -> MikroTik), gunakan routing filter v7:
# /routing filter rule
# add chain=bgp-in-rtbh rule="if (dst-len == 32 && bgp-communities includes 65535:666) { set blackhole yes; accept; }"

# --- OPSI C: Aktifkan REST API (RouterOS v7) untuk fastnetmon-notify.sh ---
# Disarankan batasi 'address=' hanya dari IP server monitoring / FastNetMon!
# /ip service set www-ssl disabled=no certificate=mikrotik-api address=10.0.0.0/8,192.168.0.0/16

# --- OPSI D: Traffic Flow (IPFIX) ke FastNetMon + SYN Cookies + Bruteforce Guard ---
# Kirim flow semua trafik client (termasuk SYN flood non-DNS) ke FastNetMon UDP 2055:
# /ip traffic-flow
# set enabled=yes interfaces=all cache-entries=64k active-flow-timeout=1m inactive-flow-timeout=15s
# /ip traffic-flow target
# add dst-address=IP_SERVER_FASTNETMON port=2055 version=ipfix
#
# Lindungi CPU MikroTik dari SYN Flood:
# /ip settings set tcp-syncookies=yes
#
# Bruteforce Guard (SSH 22 & Winbox 8291): > 10 koneksi baru/menit -> masuk ddos_blackhole 15m
# /ip firewall filter
# add chain=input protocol=tcp dst-port=22,8291 connection-state=new dst-limit=10/1m,5,src-address/1m action=accept comment="Allow normal mgmt rate"
# add chain=input protocol=tcp dst-port=22,8291 connection-state=new action=add-src-to-address-list address-list=ddos_blackhole address-list-timeout=15m comment="Bruteforce -> blackhole"
