# Multi-DNS & Server Monitoring (DNSdist + Unbound + BIND9)

Paket tergabung monitoring performa cluster DNS (**DNSdist**, **Unbound**, & **BIND9**) lintas OS (**Ubuntu/Debian, OpenBSD, FreeBSD**) serta resource server utama (**RAM, CPU, Load Average, Network RX/TX**).

Tersedia **2 mode dashboard** dalam satu repo:
1. **Grafana-Style Live Dashboard (`local-dashboard/`)** — interaktif, *real-time* (poll 5 detik), tanpa `rrdtool` & tanpa dependency eksternal (Python 3 stdlib + SQLite `metrics.db`).
2. **Classic MRTG / RRDtool Dashboard (`server/`)** — grafik PNG statis via `rrdtool` & cron 5 menit.

## Fitur Utama

### Grafana-Style Live Dashboard (`local-dashboard/`)
- **Multi-Source / Multi-Format Sekaligus** (auto-detect atau eksplisit via `nodes.json`):
  - `agent` — JSON bawaan repo ini (`unbound-agent.py` / `bind-agent.py`, default port `9100`)
  - `unbound_local` — langsung menjalankan `unbound-control stats_noreset` lokal (tanpa agent)
  - `dnsdist` — webserver JSON API (`http://127.0.0.1:8083/api/v1/servers/localhost/statistics`)
  - `unbound_exporter` — format teks Prometheus (mis. `:9167/metrics`)
  - `bind_exporter` — format teks Prometheus (mis. `:9119/metrics`)
- **Perhitungan Live Akurat**: delta QPS / RCODE / prefetch / expired dihitung dari selisih counter antar poll (aman terhadap *counter reset* saat daemon restart).
- **Status `ONLINE` / `OFFLINE` Nyata**: node live yang tidak terjangkau menampilkan status `OFFLINE` + detail error koneksi (tidak pernah jatuh ke data simulasi).
- **Histori Persisten SQLite**: disimpan otomatis di `local-dashboard/metrics.db` (retensi 32 hari) sehingga rentang **15m / 1h / 6h / 24h / 7d / 30d** tetap ada lintas restart.
- **UI Interaktif ala Grafana**:
  - Dark theme, KPI stat card + sparkline, grafik hover crosshair & tooltip, klik legenda untuk toggle series, tombol fullscreen/zoom.
  - Overview 2 kolom + perbandingan *Cluster QPS by Node* + panel *Local Host Telemetry (System & Network)*.
  - Detail lengkap per node: donut *Cache Hit Ratio*, 6 grafik *time-series*, serta breakdown *Query Types*, *Transport & IPv6*, dan *DNSSEC Validation*.
  - **Mode Demo Otomatis**: jika `nodes.json` / env `*_URL` belum ada, dashboard otomatis berjalan dalam mode `SIMULATED DEMO` (dengan metrik host tetap `HOST LIVE`).
  - **Kompatibel Reverse Proxy Subpath**: seluruh path API memakai URL relatif (`api/metrics`, `api/nodes`, `status.json`, `classic`).

### Classic RRDtool Dashboard (`server/`)
- Overview 2 kolom (`dnsdist1`, `unbound1`, `unbound2`, `bind1`, `bind2`) + *System & Network*.
- Detail 6 grafik per node (`Cache Hit vs Miss`, `Hit Ratio %`, `RCODE / DNSSEC Bogus`, `Prefetch & Serve Expired`, `Recursion Latency`, `Cache Memory Usage` / `Process / Cache Memory` untuk `dnsdist1`).
- Tab **Harian (24j) / Mingguan (7h) / Bulanan (30h)**, Lightbox Zoom, auto-refresh 5 menit via JS (tanpa reset tab/filter).
- `unbound-graph.sh` memakai proteksi `flock` (dengan fallback aman), sampling CPU dari `/proc/stat`, header `X-Auth-Token` untuk `DNS_AGENT_TOKEN`, dan override config lewat `/etc/default/unbound-graph`.

## Struktur Paket
```text
dns-monitoring/
├── .gitignore
├── install.sh
├── README.md
├── agents/
│   ├── unbound-agent.py
│   ├── bind-agent.py
│   ├── systemd/dns-agent.service
│   ├── freebsd/dns_agent
│   └── openbsd/dns_agent
├── local-dashboard/
│   ├── server.py
│   ├── parsers.py
│   ├── top_collector.py
│   ├── index.html
│   ├── dns-dashboard.service
│   ├── nodes.example.json
│   └── nodes.production.example.json
└── server/
    ├── setup-rrd.sh
    ├── unbound-graph.sh
    ├── index.html
    └── nginx-dns-stats.conf
```

## Deploy Grafana-Style Dashboard di Server Produksi (5/5 Live)
```bash
# 1. Clone repo
git clone https://github.com/peyank2026/dns-monitoring.git /opt/dns-monitoring
cd /opt/dns-monitoring/local-dashboard

# 2. Siapkan konfigurasi 5 node (dnsdist1 + unbound1 lokal, unbound2/bind1/bind2 remote)
cp nodes.production.example.json nodes.json
nano nodes.json   # sesuaikan api_key dnsdist1 (dan tambah "token" jika agent pakai DNS_AGENT_TOKEN)

# 3. Verifikasi akses lokal Unbound & DNSdist
sudo unbound-control stats_noreset | head -n 5
curl -sf -H "X-API-Key: API_KEY_ANDA" http://127.0.0.1:8083/api/v1/servers/localhost/statistics | head -c 200

# 4. Jalankan sebagai service systemd (bind 127.0.0.1:8080)
sudo cp dns-dashboard.service /etc/systemd/system/
sudo systemctl daemon-reload
sudo systemctl enable --now dns-dashboard

# 5. Cek status seluruh node
sleep 10
curl -s http://127.0.0.1:8080/api/nodes | python3 -m json.tool
```

### Akses Lewat Nginx Reverse Proxy (Subpath `/dns-monitor/`)
Tambahkan di dalam blok `server { ... }` Nginx Anda:
```nginx
location = /dns-monitor {
    return 301 /dns-monitor/;
}

location /dns-monitor/ {
    proxy_pass http://127.0.0.1:8080/;
    proxy_set_header Host $host;
    auth_basic "DNS Monitoring";
    auth_basic_user_file /etc/unbound/.htpasswd;
}
```
Atau akses aman tanpa membuka port lewat SSH tunnel:
```bash
ssh -L 8080:127.0.0.1:8080 root@IP_SERVER_UTAMA
# Buka http://127.0.0.1:8080
```

### Update di Server Produksi
```bash
cd /opt/dns-monitoring && git pull
sudo systemctl restart dns-dashboard   # perlu hanya jika server.py / parsers.py berubah
```

### Environment Variable Opsional (`local-dashboard/server.py`)
| Variabel | Default | Fungsi |
| :--- | :--- | :--- |
| `DASH_HOST` | `127.0.0.1` | Alamat bind HTTP server |
| `DASH_PORT` | `8080` | Port HTTP server |
| `POLL_INTERVAL` | `5` | Interval polling node live (detik, min `2`) |
| `DNS_POLL_TIMEOUT` | `4.0` | Timeout HTTP / command per node (detik) |
| `NODES_CONFIG` | `local-dashboard/nodes.json` | Path file konfigurasi node JSON |
| `DB_PATH` | `local-dashboard/metrics.db` | Path file SQLite histori |
| `DNS_AGENT_TOKEN` | *(kosong)* | Token global header `X-Auth-Token` untuk agent |
| `DNSDIST_API_KEY` | *(kosong)* | API Key global header `X-API-Key` untuk dnsdist |
| `UNBOUND_CONTROL` | `unbound-control` | Path binary `unbound-control` untuk `unbound_local` |
| `UNBOUND_CONF` | *(kosong)* | Path `unbound.conf` opsional (`-c`) |
| `DNSDIST_TOP_ENABLED` | `on_demand` | Mode ring buffer `dnsdist -c` (`on_demand` = seperti `tcpdump`, `auto` = background, `0` = off) |
| `DNSDIST_TOP_LIMIT` | `20` | Jumlah baris Top Clients / Domains / RCODE |
| `DNSDIST_TOP_INTERVAL` | `15` | Interval polling `dnsdist -c` (detik) |
| `DNSDIST_CONF` | *(kosong)* | Path `dnsdist.conf` opsional (`-C`) |

Alternatif tanpa `nodes.json`: set `DNSDIST1_URL`, `UNBOUND1_URL`, `UNBOUND2_URL`, `BIND1_URL`, atau `BIND2_URL`. Untuk menjalankan preview lokal (macOS/Linux) dalam mode demo:
```bash
python3 local-dashboard/server.py
```

### Endpoint HTTP (`local-dashboard/server.py`)
- `/` — Grafana-style live dashboard
- `/classic` — tampilan klasik MRTG (`server/index.html`)
- `/api/metrics?range=15m|1h|6h|24h|7d|30d` — data *time-series* cluster + host
- `/api/top` — *on-demand* (`tcpdump`-style): tanpa parameter mengembalikan cache terakhir; `?refresh=1&q=<ip_or_domain>&limit=<N>` mengambil snapshot baru (`topClients`, `topQueries`, `topResponses`, `grepq`); `?trace=1` khusus refresh `grepq`; `?clear=1` membersihkan cache
- `/api/nodes` — status koneksi, format terdeteksi, error terakhir, dan jumlah sampel SQLite
- `/status.json` (alias `/api/status`) — ringkasan status node (kompatibel skema `unbound-graph.sh`)
- `/health` — health check server

---

## Instalasi Mode Klasik RRDtool (Ubuntu/Debian)
```bash
# Server monitoring utama
sudo bash install.sh server

# Node Unbound
sudo bash install.sh agent-unbound

# Node BIND9
sudo bash install.sh agent-bind
```

### Konfigurasi Token & API Key (`/etc/default/unbound-graph`)
```bash
DNSDIST_API_KEY="isi-api-key-dnsdist-yang-kuat"
DNS_AGENT_TOKEN="isi-token-agent-jika-diaktifkan"
```
> Jika `DNS_AGENT_TOKEN` diset pada agent (`unbound-agent.py` / `bind-agent.py`), `unbound-graph.sh` otomatis mengirim header `X-Auth-Token`.

### Cron Server Utama
```cron
*/5 * * * * /usr/local/bin/unbound-graph.sh
```

## Instalasi Agent di BSD
- **OpenBSD**:
  ```sh
  cp agents/unbound-agent.py /usr/local/bin/dns-agent.py && chmod +x /usr/local/bin/dns-agent.py
  cp agents/openbsd/dns_agent /etc/rc.d/dns_agent && chmod +x /etc/rc.d/dns_agent
  rcctl enable dns_agent && rcctl start dns_agent
  ```
- **FreeBSD**:
  ```sh
  cp agents/bind-agent.py /usr/local/bin/dns-agent.py && chmod +x /usr/local/bin/dns-agent.py
  cp agents/freebsd/dns_agent /usr/local/etc/rc.d/dns_agent && chmod +x /usr/local/etc/rc.d/dns_agent
  sysrc dns_agent_enable="YES" && service dns_agent start
  ```

## Catatan Konfigurasi & Keamanan
- **Unbound lokal (`unbound1`)**: pastikan `extended-statistics: yes`, `statistics-cumulative: yes`, dan blok `remote-control:` aktif di `/etc/unbound/unbound.conf`.
- **DNSdist lokal (`dnsdist1`)**: pastikan `webserver("127.0.0.1:8083")` aktif dan **ganti `apiKey` default** (`GantiAPIKeyKuat`) dengan string acak yang kuat di `/etc/dnsdist/dnsdist.conf` serta `nodes.json` / `/etc/default/unbound-graph`.
- **Counter BIND9**: pada beberapa versi BIND9 (`statistics-channels`), `CacheHits` menghitung lookup RRset internal sehingga rasio cache dapat terbaca mendekati `100%` dibanding `total_queries`.
- **File lokal yang di-ignore Git**: `local-dashboard/nodes.json` dan `local-dashboard/metrics.db*` sudah masuk `.gitignore` agar kredensial dan database lokal tidak ikut ter-commit.

---

## DDoS Mitigation, FastNetMon + MikroTik Blackhole & Bruteforce Guard

Repo ini dilengkapi deteksi anomali ala FastNetMon di dashboard (`local-dashboard/ddos_detector.py`, endpoint `/api/ddos`), konfigurasi mitigasi berlapis (`mitigation/`), serta skrip audit/uji lab (`pentest/`).

### 1. DDoS & Anomaly Guard di Dashboard (`local-dashboard/`)
- Memantau lonjakan QPS terhadap EMA baseline (dengan *warmup window* 6 sampel awal), **NXDOMAIN Water Torture**, **SERVFAIL**, bandwidth RX host, serta `showDynBlocks()` dari `dnsdist -c`.
- Variabel env opsional: `DDOS_QPS_THRESHOLD` (`15000`), `DDOS_SPIKE_MULTIPLIER` (`3.0`), `DDOS_MIN_SPIKE_QPS` (`2500`), `DDOS_WARMUP_SAMPLES` (`6`), `DDOS_NXDOMAIN_PCT` (`35`), `DDOS_SERVFAIL_PCT` (`20`), `DDOS_RX_MBPS_THRESHOLD` (`500`), `DDOS_WEBHOOK_URL`.

### 2. FastNetMon (IPFIX/NetFlow) → MikroTik RouterOS v7 Blackhole
Untuk mendeteksi SYN flood / UDP flood ke **seluruh IP client** (termasuk serangan non-DNS) dan otomatis memasukkannya ke `/ip route` blackhole atau `address-list` di MikroTik Edge:

```bash
# Jalankan di server monitoring Linux (kredensial disimpan aman di /etc/default/fastnetmon-mitigation)
sudo /opt/dns-monitoring/mitigation/setup-fastnetmon.sh \
  --prefix "160.22.6.0/24" \
  --mikrotik-host "IP_ROUTER_EDGE" \
  --mikrotik-user "USER_MIKROTIK" \
  --mikrotik-pass 'PASSWORD_KUAT' \
  --mikrotik-mode "route" \
  --pps 600000 \
  --mbps 8000
```
- **Whitelist IP infrastruktur** (`/etc/networks_whitelist`): masukkan hanya IP `/32` yang tidak boleh ter-blackhole (Router Edge, server DNS/monitoring, CGNAT/BNG core), **jangan** memasukkan seluruh subnet client.
- **Di MikroTik Edge** (lihat detail di `mitigation/mikrotik-blackhole.rsc`):
  ```rsc
  # Traffic Flow (IPFIX) ke FastNetMon UDP 2055
  /ip traffic-flow set enabled=yes interfaces=WAN_UPLINK cache-entries=128k active-flow-timeout=15s inactive-flow-timeout=5s
  /ip traffic-flow target add dst-address=IP_SERVER_FASTNETMON port=2055 version=ipfix

  # Aktifkan REST API (www-ssl) khusus dari IP server monitoring
  /certificate add name=mikrotik-api common-name=IP_ROUTER_EDGE days-valid=3650 key-size=2048 trusted=yes
  /certificate sign mikrotik-api
  /ip service set www-ssl certificate=mikrotik-api disabled=no address=IP_SERVER_FASTNETMON/32
  ```

### 3. Proteksi Bruteforce & SYN Flood di MikroTik (Low-PPS)
Serangan bruteforce (SSH, Winbox, API, RDP) biasanya ber-PPS rendah sehingga tidak memicu FastNetMon. Tangani langsung di firewall MikroTik (`mitigation/mikrotik-blackhole.rsc`):
```rsc
# Lindungi CPU router dari SYN Flood
/ip settings set tcp-syncookies=yes

# Drop cepat semua IP di daftar blackhole sebelum connection tracking
/ip firewall raw
add chain=prerouting src-address-list=ddos_blackhole action=drop comment="FastNetMon/Bruteforce Blackhole SRC"
add chain=prerouting dst-address-list=ddos_blackhole action=drop comment="FastNetMon/Bruteforce Blackhole DST"

# Bruteforce Guard (SSH 22 & Winbox 8291): > 10 koneksi baru/menit -> masuk blackhole 15 menit
/ip firewall filter
add chain=input protocol=tcp dst-port=22,8291 connection-state=new dst-limit=10/1m,5,src-address/1m action=accept comment="Allow normal mgmt rate"
add chain=input protocol=tcp dst-port=22,8291 connection-state=new action=add-src-to-address-list address-list=ddos_blackhole address-list-timeout=15m comment="Bruteforce -> blackhole"
```

### 4. Mitigasi DNS & Firewall OS (`mitigation/`)
- `mitigation/dnsdist-ddos.conf` — Dynamic Block Rules (`dynBlockRulesGroup`), opsi `BPFFilter` (eBPF/XDP), dan `TCAction()` untuk query `ANY` UDP.
- `mitigation/nftables-dns.conf` — Rate-limit port `53`/`853` & dynamic blacklist Linux.
- `mitigation/pf-dns.conf` — Rate-limit & `<abusive_dns>` overload table untuk OpenBSD/FreeBSD.

### 5. Audit Keamanan & Uji Beban Lab (`pentest/`)
> Gunakan hanya terhadap infrastruktur milik sendiri / environment lab.
```bash
# Audit non-destruktif (Open Resolver, ANY amplification, version.bind, TCP, AXFR)
./pentest/dns-audit.sh 127.0.0.1 53

# Simulasi stress-test lab (wajib --confirm-lab)
./pentest/dns-stress-lab.sh --target IP_DNS_LAB --mode watertorture --qps 3000 --duration 20 --confirm-lab
```
