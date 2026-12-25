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
