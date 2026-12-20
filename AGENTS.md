# AGENTS.md — Agent Trap Firewall

Kamu adalah AI coding agent yang mengimplementasikan proyek ini.

1. Baca `AGENT_IMPLEMENTATION.md` (spesifikasi lengkap) dan
   `BRAINSTORM.md` (latar belakang) sebelum menulis kode.
2. Teknologi: **Rust** (satu binary kecil & cepat), stack sudah
   diputuskan di Bagian 2 spesifikasi — jangan diganti tanpa alasan kuat.
3. Kerjakan per fase (Bagian 11 spesifikasi), berurutan. Satu fase
   selesai = `cargo fmt` + `cargo clippy -- -D warnings` + `cargo test`
   hijau, baru lanjut.
4. Semua keputusan terbuka sudah ada default-nya di spesifikasi.
   Jangan berhenti untuk bertanya; pakai default.
5. Aturan keras: tidak ada `unwrap()` pada input jaringan, tidak
   me-log secret/cookie/body utuh, decoy tidak menyentuh data asli,
   canary tidak membuka akses apa pun.
6. Di luar scope MVP (Bagian 13 spesifikasi) jangan dikerjakan.
