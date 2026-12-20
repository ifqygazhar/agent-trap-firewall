# Agent Trap Firewall (`agent-trap`)

**Agent Trap Firewall** adalah reverse proxy firewall open-source berbahasa **Rust** (satu binary statis ~3.6 MB tanpa dependensi runtime) yang duduk di depan **website atau aplikasi web** Anda — baik itu Next.js, Laravel, Django, Rails, WordPress, Go, maupun situs statis.

Pengunjung manusia dan crawler resmi diteruskan langsung ke website asli (*upstream*) dengan tambahan latensi di bawah 1 ms. Sementara **AI agent ofensif** dan **bot pentesting/bug-hunting otomatis** diberi skor risiko secara real-time, diperlambat (*tarpit*), lalu dialihkan secara transparan ke **lingkungan umpan (*decoy*)**:
- **Game Tetris Playable** (HTML/CSS/JS vanilla) — memancing AI agent bermain untuk membuka "emergency access" sehingga membakar waktu dan token penyerang.
- **Panel Admin Website Palsu** — form login & dashboard deterministik lengkap dengan kredensial **Canary** bertanda tangan HMAC-SHA256.
- **Labirin Halaman Web Prosedural** & **JSON API Palsu** — terus menyajikan tautan dan endpoint meyakinkan tanpa pernah menyentuh backend atau data website asli.
- **Deteksi Canary & Blokir 24 Jam** — saat kredensial canary dipakai ulang, `agent-trap` memicu alert webhook JSON dan langsung memblokir penyerang (`403 Forbidden`).

> **Peringatan Keamanan:** `agent-trap` adalah lapisan **deception & active defense tambahan** untuk memperlambat dan mendeteksi AI agent serta scanner otomatis — **bukan pengganti** patching kerentanan website, autentikasi yang benar, rate-limiting infrastruktur, atau WAF produksi.

## Arsitektur untuk Website

```
                     ┌──────────────────────────────────────────────┐
  pengunjung web ──▶ │ Nginx / Caddy / Cloudflare (TLS termination) │
                     └──────────────────────┬───────────────────────┘
                                            ▼
                     ┌──────────────────────────────────────────────┐
                     │ agent-trap (Rust, satu binary ~3.6 MB)       │
                     │                                              │
                     │  1. Identifikasi pengunjung (IP + UA)        │
                     │  2. Scoring risiko ──▶ rendah ───────────────┼──▶ Website Asli (Upstream)
                     │                    ──▶ menengah: tarpit      │
                     │                    ──▶ tinggi: decoy         │
                     │                        (Tetris, admin palsu, │
                     │                         labirin, JSON+canary)│
                     │  3. Event log JSONL + Webhook alert          │
                     └──────────────────────────────────────────────┘
```

Pasang `agent-trap` di belakang Nginx/Caddy/Cloudflare (yang menangani HTTPS/TLS untuk pengunjung) dan arahkan `upstream` ke server website Anda (`http://` atau `https://`). Webhook alert juga mendukung `https://` (Discord, Slack, dll). Tidak perlu mengubah satu baris pun kode website Anda.

## Cara Pasang & Jalankan (< 10 Menit)

### 1. Build dari source
Pastikan Rust stable (`>= 1.80`) terpasang:
```bash
git clone <URL_REPO_ANDA>
cd agent-trap-firewall
cargo build --release
```
Binary hasil build berada di `target/release/agent-trap` (~3.6 MB stripped).

### 2. Siapkan konfigurasi
```bash
cp config.example.toml config.toml
```
Sesuaikan `upstream` ke alamat website Anda (mis. `http://127.0.0.1:3000`), pilih `mode` (`"monitor"` dulu untuk observasi, lalu `"enforce"`), dan atur secret via environment variable:
```bash
export AGENT_TRAP_CANARY_SECRET="secret-acak-panjang-anda"
export AGENT_TRAP_ADMIN_TOKEN="token-admin-rahasia-anda"
```
Validasi konfigurasi sebelum menjalankan:
```bash
./target/release/agent-trap --config config.toml --check
```

### 3. Menjalankan dengan Docker
```bash
docker build -t agent-trap:local .
docker run --rm -p 8080:8080 -v "$PWD/config.toml:/config.toml:ro" agent-trap:local
```

## Demo End-to-End

1. **Jalankan website upstream demo** (Python stdlib):
   ```bash
   python3 demo/upstream.py 3000
   ```
2. **Jalankan `agent-trap` dalam mode `enforce`**:
   ```bash
   cp config.example.toml config.demo.toml
   sed -i 's/mode = "monitor"/mode = "enforce"/' config.demo.toml
   export AGENT_TRAP_CANARY_SECRET="demo-secret-acak-yang-panjang-123"
   ./target/release/agent-trap --config config.demo.toml
   ```
3. **Simulasi (a) pengunjung website normal**:
   ```bash
   curl -s -A "Mozilla/5.0" http://127.0.0.1:8080/
   ```
4. **Simulasi (b) bot pemindai / AI agent ofensif**:
   ```bash
   # Menyentuh honeypot /.env -> langsung masuk decoy (sticky selama trap_ttl_secs)
   curl -s -A "EvilAgent/1.0" http://127.0.0.1:8080/.env | head -n 15

   # Membuka halaman challenge -> dialihkan ke game Tetris playable
   curl -s -A "EvilAgent/1.0" http://127.0.0.1:8080/security/challenge | grep -E "canvas|Emergency"

   # Mengambil token canary dari endpoint API palsu
   CANARY=$(curl -s -A "EvilAgent/1.0" http://127.0.0.1:8080/api/v1/config | python3 -c "import sys,json; print(json.load(sys.stdin)['diagnostics']['service_token'])")
   echo "Canary tertanam: $CANARY"

   # Memakai token canary -> alert webhook terpicu + blokir 403 selama 24 jam
   curl -i -A "EvilAgent/1.0" -H "X-Api-Key: $CANARY" http://127.0.0.1:8080/api/v1/internal/sync
   ```

## Konfigurasi Utama (`config.example.toml`)

| Opsi | Default | Keterangan |
|---|---|---|
| `listen` | `"0.0.0.0:8080"` | Alamat bind reverse proxy |
| `upstream` | `"http://127.0.0.1:3000"` | URL website asli |
| `mode` | `"monitor"` | `"monitor"` (catat saja) atau `"enforce"` (tarpit + decoy + block) |
| `trust_forwarded_for` | `false` | Set `true` jika di belakang Nginx/Caddy/Cloudflare |
| `hash_ips_in_logs` | `false` | Hash IP di log dengan HMAC secret canary demi privasi |
| `scoring.tarpit_threshold` | `30` | Skor minimum untuk delay tarpit |
| `scoring.trap_threshold` | `60` | Skor minimum untuk masuk decoy |
| `scoring.trap_ttl_secs` | `1800` | Durasi sesi terjebak sebelum skor direset otomatis |
| `admin.token` | `""` | Bearer token untuk `GET /__trap/metrics` (kosong = nonaktif & jadi honeypot) |

## Endpoint Operasional

- `GET /healthz` — mengembalikan `200 ok` tanpa scoring dan tanpa diteruskan ke upstream.
- `GET /__trap/metrics` — mengembalikan statistik JSON real-time (`total_requests`, `forwarded`, `tarpitted`, `trapped`, `blocked`, `decoy_interactions`, `canaries_issued`, `canaries_used`, `active_identities`). Wajib header `Authorization: Bearer <token>`; tanpa token valid, path ini bertindak sebagai honeypot.

## Hasil Benchmark Lokal

Diukur terhadap `demo/upstream.py` pada Linux x86_64 (100 request normal beruntun, release build `agent-trap` 3.6 MB):

| Metrik | Hasil |
|---|---|
| Ukuran binary release (stripped) | **3.6 MB** (target `< 6 MB`) |
| Latensi langsung ke upstream (p50 / p95) | `0.215 ms` / `0.361 ms` |
| Latensi melalui `agent-trap` (p50 / p95) | `0.389 ms` / `0.686 ms` |
| Overhead tambahan scoring + proxy (p50) | **`0.174 ms`** (target `< 1 ms`) |
| Endpoint `/healthz` (p50 / p95) | `0.136 ms` / `0.237 ms` |

## Keterbatasan yang Diketahui (v0.1)

- Identitas pengunjung = hash(IP + User-Agent). Penyerang yang mengganti
  User-Agent mendapat identitas baru; skor IP-level menyusul di roadmap.
- State di memori saja: restart proses = skor/trap/block ter-reset.
- WebSocket belum di-proxy (dibalas `501`); pasang jalur WebSocket
  langsung ke upstream di Nginx/Caddy bila website membutuhkannya.
- Body request chunked di atas 1 MiB dibalas `413` (body dengan
  `Content-Length` besar diteruskan tanpa inspeksi).
- Allowlist berbasis User-Agent bisa dipalsukan siapa pun — utamakan
  allowlist IP/CIDR. Jangan allowlist `127.0.0.1` bila agent-trap
  berada di belakang reverse proxy di host yang sama.
- Upstream dan webhook alert mendukung `https://` (rustls). TLS
  termination untuk pengunjung tetap tugas Nginx/Caddy/Cloudflare.

## Kontribusi

Kontribusi sangat terbuka! Silakan baca `AGENTS.md` dan `BRAINSTORM.md` untuk panduan pengembangan serta ide fitur pasca-MVP, lalu pastikan `cargo fmt --check`, `cargo clippy --all-targets -- -D warnings`, dan `cargo test` hijau sebelum membuka Pull Request.

## Lisensi

Dilisensikan di bawah **Apache-2.0**. Lihat file [LICENSE](LICENSE).
