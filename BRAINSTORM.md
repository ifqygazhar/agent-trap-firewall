# Agent Trap Firewall — Brainstorm

Tanggal: 2026-12-20
Status: brainstorm, belum ada kode

## Ide inti

Firewall/deception layer open source untuk website & API yang, ketika
mendeteksi perilaku anomali khas AI agent ofensif (bug hunting /
penetration testing otomatis), tidak langsung memblokir, melainkan
mengalihkan agent ke lingkungan umpan (decoy): game seperti Tetris,
labirin halaman, panel admin palsu, dan kredensial canary. Tujuannya
membuang waktu & token penyerang, memberi defender waktu bereaksi,
dan menghasilkan sinyal deteksi berkeyakinan tinggi.

Inspirasi: eksperimen Tracebit (Des 2026) — agent ofensif di lingkungan
AWS simulasi terpancing umpan game yang menjanjikan emergency access key;
hasilnya objektif serangan yang tercapai turun ~21%, durasi ~2,7x,
biaya token ~2x. Catatan: sebagian agent melewati umpan, curang, atau
mendelegasikan game ke sub-agent — jadi ini lapisan tambahan, bukan
pengganti WAF/patching.

## Prinsip desain

1. **Bukan pengganti keamanan asli.** Tetap butuh patching, auth yang
   benar, rate limit, WAF konvensional. Trap adalah lapisan deception.
2. **Umpan tidak pernah memberi hadiah nyata.** Semua kredensial di
   decoy adalah canary: tidak membuka akses apa pun, dan pemakaiannya
   memicu alert.
3. **Biaya defender harus mendekati nol.** Decoy statis/prosedural,
   ter-cache, respons diperlambat (tarpit). Jangan sampai kita yang
   kena biaya bandwidth/compute lebih besar dari penyerang.
4. **False positive adalah musuh utama.** Pengguna manusia, pentester
   resmi, scanner sah, dan AI assistant yang diotorisasi pengguna
   tidak boleh terjebak. Mode awal: monitor-only, lalu bertahap.
5. **Isolasi total.** Decoy tidak menyentuh data, secret, atau jaringan
   internal yang asli.

## Arsitektur yang realistis

Tidak ada satu plugin ajaib untuk semua teknologi. Bentuknya:
**core engine + adapter**.

- **Core engine** (Rust, satu binary): scoring risiko,
  state sesi, aturan YAML, decoy server, canary, webhook alert.
- **Adapter universal**: reverse proxy / sidecar di depan aplikasi
  apa pun (Nginx, Caddy, Traefik, Envoy), Cloudflare Worker,
  AWS (WAF + Lambda@Edge / ALB).
- **Middleware SDK** (opsional, menyusul): Express/Next.js, Laravel,
  Django, Go, dll — untuk sinyal yang lebih kaya dari dalam aplikasi.
- **Aplikasi native (Android/iOS)**: trap tidak bisa hidup di client
  saja, karena penyerang menyerang API-nya langsung. SDK mobile hanya
  mengirim sinyal (Play Integrity / App Attest); keputusan &
  pengalihan tetap di API gateway/backend.

## Deteksi (risk scoring, bukan satu sinyal)

- Pola payload: SQLi/XSS/path traversal/SSRF, enumerasi ID,
  brute force auth, fuzzing parameter.
- Perilaku: kecepatan & urutan request tidak manusiawi, mengunjungi
  banyak endpoint sensitif tanpa alur normal, mengabaikan robots.txt.
- Honeypot pasif: link tersembunyi, endpoint umpan
  (`/.env`, `/admin-backup`, `/debug` palsu), field form tak terlihat.
  Menyentuh ini = sinyal kuat.
- Fingerprint client & reputasi IP/ASN (opsional, hati-hati privasi).

## Respons bertingkat

1. Skor rendah: izinkan, catat.
2. Skor menengah: throttle / tarpit (respons lambat), challenge
   proof-of-work atau CAPTCHA manusia.
3. Skor tinggi: alihkan ke decoy — Tetris/labirin/panel palsu dengan
   "progres" yang terasa nyata, kredensial canary di ujungnya.
4. Canary dipakai / trap disentuh dalam: alert ke defender, blokir
   sesi/IP, simpan bukti untuk analisis.

Kenapa Tetris saja tidak cukup: agent pintar akan sadar game itu
tidak relevan lalu pergi, atau menulis bot solver murah tanpa membakar
token LLM. Yang membakar token adalah umpan yang terlihat seperti
jalan menuju tujuan agent (kunci akses, panel admin, data) dan
membutuhkan penalaran berulang. Game adalah variasi yang lucu dan
terbukti memancing, tapi decoy "aplikasi palsu" kemungkinan lebih
efektif untuk jangka panjang.

## Pembeda dari yang sudah ada

- Cloudflare AI Labyrinth, Nepenthes, Iocaine: fokus crawler/scraper.
- Anubis: proof-of-work gate anti-bot.
- Celah yang bisa diambil: fokus **AI agent ofensif yang berinteraksi
  dengan aplikasi/API**, open source, self-hosted, decoy interaktif +
  canary + metrik "waktu/token penyerang yang terbuang".

## MVP yang masuk akal

1. Reverse proxy core (Rust) di depan aplikasi demo.
2. Aturan scoring dasar + honeypot endpoint.
3. Satu decoy: Tetris + panel admin palsu + canary credential.
4. Dashboard/log sederhana + webhook alert.
5. Aplikasi demo rentan + pengujian dengan bot/agent simulasi.
6. Metrik: request terbuang, waktu terjebak, false positive.

## Risiko & pertanyaan terbuka

- Agent makin pintar mengenali decoy → decoy harus bervariasi.
- Legal/etika: jangan menjebak pengguna sah; transparansi untuk
  pemilik situs; jangan membalas menyerang penyerang.
- Biaya & DoS: trap tidak boleh jadi amplifier yang merugikan pemilik.
- Nama produk, lisensi (MIT/Apache-2.0), model bisnis (core OSS +
  dashboard/intel berbayar).
