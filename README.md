# Multi-DNS & Server Monitoring (DNSdist + Unbound + BIND9 + RRDtool)

Paket tergabung monitoring performa cluster DNS (**DNSdist**, **Unbound**, & **BIND9**) lintas OS (**Ubuntu/Debian, OpenBSD, FreeBSD**) serta resource server utama (**RAM, CPU, Load Average, Network RX/TX**).

## Fitur Utama
- **Overview Ringkas (2 Kolom)**: menampilkan grafik *Cache Hit vs Miss* dari kelima DNS (`dnsdist1`, `unbound1`, `unbound2`, `bind1`, `bind2`) dalam 2 kolom + grafik *System & Network* di bawah.
- **Detail Lengkap per Node (DNSdist & DNS 1–4)**: klik salah satu DNS di sidebar untuk melihat 6 grafik lengkap dalam 2 kolom:
  - `Cache Hit vs Miss & Total QPS`
  - `Cache Hit Ratio (%)`
  - `DNS Responses & Blokir` (`NOERROR`, `NXDOMAIN`, `SERVFAIL`, `REFUSED`, `DNSSEC Bogus`)
  - `Prefetch & Serve Expired`
  - `Recursion Latency (ms)`
  - `Cache Memory Usage` (`RRset` & `Message`, atau `Process / Cache Memory` untuk `dnsdist1`)
- **Sidebar Klasik MRTG**: status `ONLINE`/`OFFLINE` real-time dari `status.json`, tab **Harian (24j) / Mingguan (7h) / Bulanan (30h)**, tombol Refresh, auto-refresh 5 menit (tanpa reset tab/filter), dan Lightbox Zoom.
- **Skrip Stabil & Kompatibel**:
  - `unbound-graph.sh` memakai proteksi `flock` (dengan fallback aman), sampling CPU akurat dari `/proc/stat`, environment variable untuk heredoc Python (tanpa konflik `stdin`), dukungan header `X-Auth-Token` untuk `DNS_AGENT_TOKEN`, override konfigurasi lewat `/etc/default/unbound-graph`, dan otomatis membuat `*-extra.rrd` tanpa mengganggu histori RRD lama.
  - Agent `unbound-agent.py` & `bind-agent.py` mengekspor JSON lengkap (kompatibel mundur dengan format agent flat 5 field).
- **Dashboard Preview Lokal (Grafana Style)**: tersedia di `local-dashboard/` (Python 3 stdlib, tanpa `rrdtool`), menampilkan metrik ala Grafana interaktif beserta telemetri host lokal secara live.

## Struktur Paket
```
dns-monitoring/
├── install.sh
├── README.md
├── agents/
│   ├── unbound-agent.py
│   ├── bind-agent.py
│   ├── systemd/dns-agent.service
│   ├── freebsd/dns_agent
│   └── openbsd/dns_agent
├── server/
│   ├── setup-rrd.sh
│   ├── unbound-graph.sh
│   ├── index.html
│   └── nginx-dns-stats.conf
└── local-dashboard/
    ├── server.py
    └── index.html
```

## Preview Lokal Bergaya Grafana (macOS / Linux)
```bash
python3 local-dashboard/server.py
# Buka http://127.0.0.1:8080 (tampilan klasik tersedia di /classic)
```
Untuk menghubungkan preview lokal ke agent/dnsdist asli, set environment variable seperti `UNBOUND1_URL`, `BIND1_URL`, `DNSDIST1_URL`, `DNS_AGENT_TOKEN`, dan `DNSDIST_API_KEY`.

## Konfigurasi Token & API Key Produksi (`/etc/default/unbound-graph`)
```bash
DNSDIST_API_KEY="isi-api-key-dnsdist-yang-kuat"
DNS_AGENT_TOKEN="isi-token-agent-jika-diaktifkan"
```
> Jika `DNS_AGENT_TOKEN` diset pada agent (`unbound-agent.py` / `bind-agent.py`), `unbound-graph.sh` otomatis mengirim header `X-Auth-Token`.

## Instalasi / Update Cepat (Ubuntu/Debian)
```bash
# Server monitoring utama
sudo bash install.sh server

# Node Unbound
sudo bash install.sh agent-unbound

# Node BIND9
sudo bash install.sh agent-bind
```

## Cron Server Utama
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

## Catatan Unbound Lokal (`dns1`)
Pastikan `extended-statistics: yes`, `statistics-cumulative: yes`, dan blok `remote-control:` aktif di `/etc/unbound/unbound.conf`, lalu uji dengan `sudo unbound-control stats_noreset | head -n 20`.
