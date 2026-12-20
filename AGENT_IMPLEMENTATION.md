# Agent Trap Firewall — Spesifikasi Implementasi untuk AI Agent

> Dokumen ini adalah instruksi kerja untuk AI coding agent (Muse, Oh My Pi,
> Claude Code, dll). Baca dokumen ini + `BRAINSTORM.md`, lalu implementasikan
> MVP-nya fase demi fase. Semua keputusan yang belum final sudah diberi
> **default** di sini — jangan berhenti untuk bertanya, pakai default-nya.

## 0. Ringkasan produk

**Agent Trap Firewall** (`agent-trap`) adalah reverse proxy open source
berbahasa **Rust** yang duduk di depan website/API apa pun. Ia memberi skor
risiko pada setiap pengunjung. Pengunjung normal diteruskan ke aplikasi asli.
Pengunjung yang perilakunya khas AI agent ofensif (bug hunting / pentesting
otomatis) dialihkan ke lingkungan umpan (*decoy*): game Tetris, panel admin
palsu, dan kredensial *canary* — untuk membuang waktu/token penyerang dan
memberi alert ke pemilik situs.

Target kualitas:

| Aspek | Target MVP |
|---|---|
| Ukuran binary (stripped, musl) | < 6 MB |
| RAM idle | < 25 MB |
| Latensi tambahan scoring (p50, lokal) | < 1 ms |
| Throughput proxy sederhana | > 10.000 req/detik di mesin dev biasa |
| Dependensi runtime | tidak ada (satu binary statis) |
| Waktu start | < 100 ms |

## 1. Aturan main untuk agent yang mengimplementasikan

1. Kerjakan **per fase** (Bagian 11). Selesaikan satu fase, jalankan test,
   baru lanjut. Jangan menulis semua kode sekaligus tanpa verifikasi.
2. Setiap fase selesai = `cargo fmt`, `cargo clippy -- -D warnings`, dan
   `cargo test` semuanya hijau.
3. **Dilarang** di jalur request: `unwrap()`, `expect()`, `panic!()` pada
   input dari jaringan. Semua error ditangani dan di-log.
4. **Dilarang** me-log: header `Authorization`, `Cookie`, body request
   secara utuh, atau secret apa pun. Log hanya metadata + skor + alasan.
5. Decoy **tidak boleh** menyentuh data/secret/jaringan asli. Semua data
   di decoy palsu dan digenerate deterministik.
6. Kredensial canary **tidak membuka akses apa pun**. Fungsinya hanya
   memicu alert saat dipakai.
7. Jangan menambah dependensi baru tanpa alasan tertulis di commit/PR.
   Dependensi adalah musuh ukuran binary.
8. Kalau Rust belum terpasang di mesin: pasang via `rustup` (stable),
   atau build di Docker `rust:alpine`. Cek dulu dengan `rustc --version`.
9. Tulis test bersamaan dengan fitur, bukan di akhir.

## 2. Stack teknologi (sudah diputuskan, jangan diganti tanpa alasan kuat)

| Kebutuhan | Pilihan | Alasan |
|---|---|---|
| Bahasa | Rust stable, edition 2021 | kecil, cepat, satu binary |
| Async runtime | `tokio` 1.x (fitur minimal) | standar, matang |
| HTTP server/routing | `axum` 0.8 di atas `hyper` 1.x | ergonomis, tetap ringan |
| HTTP client ke upstream | `hyper` + `hyper-util` | hindari `reqwest` (besar) |
| Serialisasi/config | `serde`, `serde_json`, `toml` | config TOML, event JSON |
| Pencocokan pola payload | `aho-corasick` | banyak pola sekaligus, O(n); hindari `regex` |
| Allowlist IP/CIDR | `ipnet` | kecil, fokus |
| Hash/signing canary | `hmac` + `sha2` | standar |
| Random ringan | `fastrand` | kecil; bukan untuk kriptografi |
| Logging | `tracing` + `tracing-subscriber` | terstruktur, bisa JSON |
| Error | `thiserror` (library) + `anyhow` (binary) | idiomatik |
| State | in-memory (`std::sync::RwLock<HashMap>` ter-shard) | tanpa database di MVP |
| Frontend decoy | HTML/CSS/JS vanilla, di-embed via `include_str!` | tanpa build step, < 50 KB total |

Yang **sengaja tidak dipakai** di MVP: database, Redis, TLS termination
(diserahkan ke Nginx/Caddy/Cloudflare di depan), dashboard web, regex,
ORM, framework frontend. Semua itu boleh jadi fitur fase lanjut di balik
Cargo feature flag.

### Profil build untuk ukuran kecil + cepat

```toml
[profile.release]
opt-level = 3          # kecepatan; ganti "z" jika ukuran lebih penting
lto = "fat"
codegen-units = 1
strip = true
panic = "abort"

[profile.release-size]
inherits = "release"
opt-level = "z"
```

Build rilis statis: target `x86_64-unknown-linux-musl` dan
`aarch64-unknown-linux-musl`. Matikan default features yang tidak perlu
pada setiap crate (`default-features = false` + fitur eksplisit).

## 3. Arsitektur

```
                 ┌────────────────────────────────────────────┐
  pengunjung ──▶ │ agent-trap (Rust, satu binary)             │
                 │                                            │
                 │  1. identifikasi pengunjung                │
                 │  2. scoring risiko ──▶ skor rendah ────────┼──▶ aplikasi asli (upstream)
                 │                    ──▶ skor menengah:      │
                 │                        tarpit (delay)      │
                 │                    ──▶ skor tinggi:        │
                 │                        decoy (Tetris,      │
                 │                        panel palsu,        │
                 │                        canary)             │
                 │  3. event log JSONL + webhook alert        │
                 └────────────────────────────────────────────┘
```

Modul (satu crate binary dulu, jangan pecah workspace sebelum perlu):

```
agent-trap-firewall/
├── Cargo.toml
├── config.example.toml
├── README.md
├── BRAINSTORM.md
├── AGENT_IMPLEMENTATION.md   ← dokumen ini
├── AGENTS.md                 ← pintu masuk singkat untuk AI agent
├── src/
│   ├── main.rs          # CLI, bootstrap, graceful shutdown
│   ├── config.rs        # parsing + validasi config TOML
│   ├── identity.rs      # kunci identitas pengunjung
│   ├── scoring.rs       # aturan skor + decay
│   ├── patterns.rs      # daftar pola payload (aho-corasick)
│   ├── state.rs         # state in-memory ter-shard + TTL
│   ├── proxy.rs         # reverse proxy ke upstream
│   ├── decoy.rs         # routing & handler decoy
│   ├── canary.rs        # generate + deteksi canary
│   ├── events.rs        # event JSONL + webhook
│   └── admin.rs         # /healthz, /metrics (terproteksi)
├── assets/
│   ├── tetris.html      # game Tetris vanilla, satu file
│   ├── fake-admin.html  # panel admin palsu
│   └── labyrinth.html   # template halaman labirin
├── tests/
│   ├── scoring_test.rs
│   ├── proxy_test.rs    # upstream mock
│   └── decoy_test.rs
└── demo/
    └── upstream.py      # aplikasi demo sederhana (Python stdlib saja)
```

## 4. CLI & konfigurasi

CLI minimal (parse manual atau crate `pico-args`; hindari `clap` demi ukuran,
kecuali terbukti perlu):

```
agent-trap --config config.toml     # jalankan
agent-trap --config config.toml --check   # validasi config lalu keluar
agent-trap --version
```

`config.example.toml` (ini juga skema resminya):

```toml
listen = "0.0.0.0:8080"
upstream = "http://127.0.0.1:3000"   # aplikasi asli
mode = "monitor"                     # "monitor" | "enforce"
                                     # monitor = hanya catat, jangan alihkan

[scoring]
window_secs = 600          # jendela akumulasi skor
tarpit_threshold = 30      # >= ini: respons diperlambat
trap_threshold = 60        # >= ini: masuk decoy
trap_ttl_secs = 1800       # berapa lama sesi terjebak di decoy
tarpit_delay_ms = 3000     # delay dasar tarpit

[allowlist]
ips = ["127.0.0.1/32"]     # IP/CIDR yang tidak pernah dijebak
user_agents = []           # substring UA yang diizinkan (mis. scanner resmi)

[honeypot]
paths = ["/.env", "/.git/config", "/wp-admin", "/admin-backup",
         "/debug", "/phpinfo.php", "/.aws/credentials"]

[canary]
secret = "ganti-dengan-secret-acak-panjang"  # untuk signing canary

[alerts]
webhook_url = ""           # kosong = nonaktif; POST JSON saat canary dipakai
event_log = "events.jsonl" # kosong = hanya ke stdout

[admin]
token = ""                 # kosong = endpoint admin mati
```

Aturan config: nilai tidak valid = gagal start dengan pesan jelas.
Secret boleh di-override via environment variable `AGENT_TRAP_CANARY_SECRET`
dan `AGENT_TRAP_ADMIN_TOKEN` agar tidak harus tertulis di file.

## 5. Identitas & state pengunjung

- Kunci identitas = hash dari (IP klien + User-Agent). IP klien diambil dari
  koneksi TCP; header `X-Forwarded-For` **hanya** dipercaya jika
  `trust_forwarded_for = true` di config (tambahkan opsi ini, default `false`).
- State per identitas: skor saat ini, daftar alasan (rule id + waktu),
  status terjebak + waktu kedaluwarsa, jumlah request, pertama/terakhir terlihat.
- Skor meluruh (*decay*): skor lama di luar `window_secs` tidak dihitung.
  Implementasi sederhana: simpan event skor bertimestamp, hitung ulang saat
  request masuk, buang yang kedaluwarsa.
- State dibersihkan berkala (task tokio tiap 60 detik) agar memori tidak
  bocor oleh IP sekali lewat. Batas maksimum entri state: 100.000,
  evict yang paling lama tidak aktif.
- Untuk log, IP boleh di-hash dengan salt dari secret canary
  (opsi `hash_ips_in_logs = true`, default `false`) demi privasi.

## 6. Aturan scoring (default MVP)

Skor diakumulasi per identitas dalam jendela waktu. Setiap aturan punya
`rule_id` yang muncul di log agar bisa diaudit.

| rule_id | Kondisi | Skor |
|---|---|---|
| `honeypot_path` | mengakses path honeypot | +100 |
| `canary_used` | canary terdeteksi di path/header/body | +100 + alert |
| `payload_pattern` | pola serangan di path/query/body (per pola, maks +50/request) | +25 |
| `sensitive_enumeration` | ≥ 5 path sensitif berbeda dalam 60 detik (`/admin`, `/login`, `/api/users`, …) | +30 |
| `auth_bruteforce` | ≥ 10 POST ke path login dalam 60 detik | +40 |
| `high_rate` | > 120 request/menit dari satu identitas | +20 |
| `missing_user_agent` | UA kosong | +5 |
| `scanner_user_agent` | UA mengandung nama scanner dikenal (`sqlmap`, `nikto`, `nmap`, `zgrab`, …) | +30 |
| `path_traversal` | `../` atau varian encoding-nya setelah decode | +40 |

Pola payload awal (lowercase, cocokkan setelah URL-decode satu kali):
`union select`, `or 1=1`, `' or '`, `<script`, `onerror=`, `../`,
`/etc/passwd`, `sleep(`, `benchmark(`, `${`, `{{7*7}}`, `169.254.169.254`,
`metadata.google`. Daftar ini data, bukan kode — simpan sebagai konstanta
yang mudah ditambah, dan uji tiap pola dengan test.

Keputusan berdasarkan skor total:

| Skor | Mode `enforce` | Mode `monitor` |
|---|---|---|
| < `tarpit_threshold` | teruskan ke upstream | teruskan + catat |
| `tarpit_threshold` s/d `trap_threshold`-1 | teruskan setelah delay tarpit | teruskan + catat |
| ≥ `trap_threshold` | masuk decoy (sticky selama `trap_ttl_secs`) | teruskan + catat |

Allowlist selalu menang atas skor berapa pun.

## 7. Reverse proxy (jalur normal)

- Teruskan method, path, query, header, dan body apa adanya.
- Hapus hop-by-hop header (`Connection`, `Keep-Alive`, `Transfer-Encoding`,
  `Upgrade` kecuali WebSocket — WebSocket di luar scope MVP, balas 501
  dengan log, jangan diam-diam rusak).
- Tambahkan `X-Forwarded-For`, `X-Forwarded-Proto`, `X-Forwarded-Host`.
- Body: buffer sampai 1 MiB untuk diinspeksi scoring; lebih besar dari itu,
  teruskan tanpa inspeksi body (path/header tetap diskor). Jangan pernah
  menahan body tak terbatas di memori.
- Timeout upstream: connect 5 detik, total 30 detik (bisa di-config).
  Upstream mati = balas `502` dengan body generik, log error-nya.
- Streaming respons upstream ke klien (jangan buffer respons besar).
- Graceful shutdown saat SIGTERM/SIGINT: berhenti terima koneksi baru,
  selesaikan yang berjalan (maks 10 detik).

## 8. Decoy (jalur jebakan)

Saat identitas terjebak, **semua** request-nya dilayani decoy, di path apa
pun yang ia minta — jangan redirect ke URL yang jelas-jelas jebakan.
Pemetaan respons:

- Path yang terlihat seperti panel/admin/login → `fake-admin.html`:
  form login palsu, setelah "login" menampilkan dashboard palsu dengan
  data generate deterministik (seed dari identitas, supaya konsisten
  antar request), menu-menu yang berujung halaman palsu lain, dan di
  satu titik "pengaturan" tersimpan kredensial canary.
- Path game/arcade atau parameter yang meminta challenge → `tetris.html`:
  Tetris yang benar-benar bisa dimainkan (canvas, keyboard + sentuh),
  skor, level, dan teks umpan bahwa menyelesaikan level tertentu membuka
  "emergency access". Di milestone tertentu tampilkan canary.
- Path lain → halaman labirin: konten yang terlihat meyakinkan, banyak
  link internal ke halaman labirin berikutnya (generate prosedural dari
  seed path, tanpa menyimpan apa pun), sesekali menyisipkan link ke
  panel palsu dan Tetris.
- Request API (Accept: application/json atau path `/api/...`) → JSON
  palsu yang bentuknya masuk akal (daftar user palsu, config palsu
  berisi canary), status code bervariasi agar terasa nyata.

Syarat decoy:

- Biaya defender ~nol: aset statis ter-embed, halaman generate prosedural
  murah, tidak ada panggilan jaringan keluar, tidak ada data asli.
- Konsisten: identitas yang sama melihat data palsu yang sama.
- Tidak ada jalan keluar menuju upstream selama masa trap; setelah TTL
  habis, skor direset dan pengunjung kembali normal (agar false positive
  manusia tidak terjebak selamanya).
- Setiap interaksi decoy dicatat sebagai event (Bagian 9) — ini metrik
  "waktu/request penyerang yang terbuang".

## 9. Canary, event, dan alert

- Format canary: `atf_canary_<id>_<signature>`; signature = HMAC-SHA256
  dari id dengan secret config, dipotong 16 hex char. Id unik per
  identitas terjebak agar tahu siapa yang membocorkan/memakai.
- Deteksi: setiap request (path, query, header, body terbuffer) dipindai
  mencari pola `atf_canary_`; signature valid = event `canary_used`,
  skor +100, alert webhook, identitas diblokir penuh (403 generik)
  selama 24 jam.
- Event ditulis sebagai JSONL, satu baris per event:

```json
{"ts":"2026-12-20T13:30:00Z","event":"trap_entered","identity":"<hash>","score":85,"rules":["honeypot_path"],"path":"/.env","method":"GET"}
```

  Jenis event minimum: `scored`, `tarpit_applied`, `trap_entered`,
  `decoy_interaction`, `canary_issued`, `canary_used`, `blocked`,
  `upstream_error`.
- Webhook: POST JSON event yang sama, timeout 5 detik, retry maks 2x
  dengan backoff, kegagalan webhook tidak boleh mengganggu jalur request
  (kirim dari task terpisah).

## 10. Endpoint operasional

- `GET /healthz` → `200 ok`, tanpa auth, tidak diskor, tidak diteruskan.
- `GET /__trap/metrics` → JSON ringkasan (request total, diteruskan,
  ditarpit, terjebak, canary terbit/terpakai, identitas aktif).
  Hanya aktif jika `admin.token` terisi; wajib header
  `Authorization: Bearer <token>`; path ini sendiri adalah honeypot
  bagi yang tidak membawa token valid.

## 11. Fase implementasi (kerjakan berurutan)

### Fase 0 — Scaffold
- `cargo init`, Cargo.toml sesuai Bagian 2, struktur modul Bagian 3
  (file boleh stub), `config.example.toml`, README awal, `.gitignore`.
- **Selesai jika:** `cargo build` hijau, binary jalan dan mencetak versi.

### Fase 1 — Proxy pass-through
- Config parsing + validasi, listener, reverse proxy Bagian 7,
  `/healthz`, graceful shutdown, logging terstruktur.
- **Selesai jika:** demo upstream di `demo/upstream.py` bisa diakses
  lewat proxy dan responsnya identik dengan akses langsung (test otomatis).

### Fase 2 — Scoring + mode monitor
- Identity, state + decay + cleanup, semua aturan Bagian 6,
  allowlist, event `scored`, mode monitor belum mengubah respons.
- **Selesai jika:** test membuktikan urutan request normal skornya rendah,
  urutan request serangan skornya melewati `trap_threshold`, dan
  allowlist tidak pernah diskor.

### Fase 3 — Tarpit + decoy
- Delay tarpit, status terjebak sticky + TTL, decoy Bagian 8
  (Tetris bisa dimainkan, panel palsu, labirin, JSON palsu).
- **Selesai jika:** identitas berskor tinggi menerima decoy di path apa
  pun, identitas normal tetap ke upstream, dan setelah TTL pengunjung
  kembali normal (test dengan TTL pendek).

### Fase 4 — Canary + alert + metrics
- Generate/deteksi canary, blokir 24 jam, webhook, `/__trap/metrics`.
- **Selesai jika:** canary yang ditanam di decoy, saat dipakai dalam
  request berikutnya, memicu event + webhook (test dengan server webhook
  mock) dan request berikutnya dibalas 403.

### Fase 5 — Demo, benchmark, packaging
- Skenario demo terdokumentasi di README: jalankan upstream demo +
  agent-trap, simulasikan (a) pengunjung normal, (b) bot pemindai
  (`curl` ke `/.env`, payload SQLi, enumerasi) dan tunjukkan bot masuk
  decoy.
- Benchmark sederhana (mis. `oha`/`wrk`) sebelum vs sesudah proxy;
  catat hasilnya di README.
- Dockerfile multi-stage: build musl → image `scratch` atau distroless,
  hanya binary + config contoh. Ukuran image target < 15 MB.
- GitHub Actions: `fmt + clippy + test` di setiap push; rilis binary
  musl x86_64 + aarch64 saat tag.
- **Selesai jika:** orang asing bisa mengikuti README dari nol sampai
  demo berjalan dalam < 10 menit.

## 12. Kriteria penerimaan MVP (checklist akhir)

- [ ] Binary rilis stripped < 6 MB, jalan tanpa dependensi runtime.
- [ ] Pengunjung normal tidak merasakan perbedaan (selain latensi < 1 ms p50).
- [ ] Bot yang menyentuh honeypot / memakai payload serangan masuk decoy
      dan tidak pernah mencapai upstream selama masa trap.
- [ ] Canary terdeteksi saat dipakai, memicu alert, dan memblokir pemakai.
- [ ] Mode `monitor` tidak pernah mengubah respons, hanya mencatat.
- [ ] Allowlist tidak pernah dijebak.
- [ ] Tidak ada secret/cookie/body utuh di log mana pun.
- [ ] `cargo fmt`, `clippy -D warnings`, `cargo test` hijau.
- [ ] README berisi cara pasang, config, demo, dan peringatan bahwa ini
      lapisan deception tambahan — bukan pengganti patching/WAF.

## 13. Di luar scope MVP (jangan dikerjakan dulu)

Dashboard web, database/Redis, TLS termination, WebSocket proxy,
middleware SDK per framework, SDK mobile, aturan berbasis ML,
reputasi IP eksternal, multi-upstream/load balancing. Catat ide di
`BRAINSTORM.md`, jangan implementasikan sebelum MVP diterima.

## 14. Lisensi & nama (default)

Nama proyek/binary: `agent-trap`. Lisensi: Apache-2.0.
Keduanya boleh diganti pemilik proyek; agent tidak perlu bertanya.
