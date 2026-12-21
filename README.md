<p align="center">
  <img src="docs/logo.svg" alt="Agent Trap Firewall logo" width="220">
</p>

<h1 align="center">Agent Trap Firewall (<code>agent-trap</code>)</h1>

<p align="center">
  <strong>Don't just block offensive AI agents. Waste their time and tokens.</strong>
</p>

<p align="center">
  <img src="docs/demo.gif" alt="Humans pass through to the real website while offensive AI agents are diverted into the decoy trap" width="720">
</p>

**Agent Trap Firewall** is an open-source reverse-proxy firewall written in **Rust** (a single ~3.6 MB static binary, no runtime dependencies) that sits in front of your **website or web application** — Next.js, Laravel, Django, Rails, WordPress, Go, or a static site.

Human visitors and legitimate crawlers are forwarded straight to your real website (the *upstream*) with under 1 ms of added latency. **Offensive AI agents** and **automated pentesting / bug-hunting bots**, on the other hand, are risk-scored in real time, slowed down (*tarpitted*), and then transparently redirected into a **decoy environment**:

- **Playable Tetris game** (vanilla HTML/CSS/JS) — lures AI agents into playing for "emergency access", burning attacker time and tokens.
- **Fake website admin panel** — a deterministic login form and dashboard planted with HMAC-SHA256-signed **canary credentials**.
- **Procedural page labyrinth** & **fake JSON API** — an endless supply of convincing links and endpoints that never touch your real backend or data.
- **Canary detection & 24-hour block** — when a canary credential is reused, `agent-trap` fires a JSON webhook alert and immediately blocks the attacker (`403 Forbidden`).

> **Security warning:** `agent-trap` is an additional **deception & active-defense layer** for slowing down and detecting AI agents and automated scanners — it is **not a replacement** for patching website vulnerabilities, proper authentication, infrastructure rate limiting, or a production WAF.

## Live Demo

A real victim site protected by the Cloudflare adapter is live at
**https://daychair-landing.rapidquartz728.workers.dev/** — an ordinary
dental-scheduling landing page (Daychair) with `agent-trap` running in
front of it in `enforce` mode, state persisted in Cloudflare KV.

Try it like an attacker would:

1. Open the homepage — you get the real Daychair site.
2. Probe a honeypot path such as `/.env` — you are diverted into the decoy
   labyrinth instead.
3. Go back to `/` — you stay in the decoy (sticky trap, 30 minutes), even
   if you rotate your User-Agent.
4. Visit `/security/challenge` — the Tetris gate. Clear 3 lines to "unlock"
   an emergency access token; it is a canary, and using it triggers a
   24-hour block.

## How It Works

```
                     ┌──────────────────────────────────────────────┐
   web visitor ────▶ │ Nginx / Caddy / Cloudflare (TLS termination) │
                     └──────────────────────┬───────────────────────┘
                                            ▼
                     ┌──────────────────────────────────────────────┐
                     │ agent-trap (Rust, one ~3.6 MB binary)        │
                     │                                              │
                     │  1. Identify visitor (IP + User-Agent)       │
                     │  2. Risk scoring ──▶ low ────────────────────┼──▶ Real Website (Upstream)
                     │                  ──▶ medium: tarpit delay    │
                     │                  ──▶ high: decoy             │
                     │                      (Tetris, fake admin,    │
                     │                       labyrinth, JSON+canary)│
                     │  3. JSONL event log + webhook alerts         │
                     └──────────────────────────────────────────────┘
```

Place `agent-trap` behind Nginx/Caddy/Cloudflare (which terminates HTTPS/TLS for visitors) and point `upstream` at your website server (`http://` or `https://`). Alert webhooks also support `https://` (Discord, Slack, etc.). No changes to your website code are needed.

Risk scoring combines payload patterns (SQLi, XSS, path traversal, SSRF probes), behavior (enumeration, auth brute force, request rate), scanner User-Agents, and passive honeypot paths such as `/.env` and `/.git/config`. Start in `monitor` mode to observe scores without changing any response, then switch to `enforce`.

## Install & Run (< 10 Minutes)

### 1. Build from source

Make sure stable Rust (`>= 1.80`) is installed:

```bash
git clone https://github.com/ifqygazhar/agent-trap-firewall.git
cd agent-trap-firewall
cargo build --release
```

The binary is at `target/release/agent-trap` (~3.6 MB stripped).

### 2. Prepare the configuration

```bash
cp config.example.toml config.toml
```

Adjust `upstream` to your website's address (e.g. `http://127.0.0.1:3000`), pick a `mode` (`"monitor"` first for observation, then `"enforce"`), and set secrets via environment variables:

```bash
export AGENT_TRAP_CANARY_SECRET="your-long-random-secret"
export AGENT_TRAP_ADMIN_TOKEN="your-admin-token"
```

Validate the configuration before running:

```bash
./target/release/agent-trap --config config.toml --check
```

### 3. Run with Docker

```bash
docker build -t agent-trap:local .
docker run --rm -p 8080:8080 -v "$PWD/config.toml:/config.toml:ro" agent-trap:local
```

### 4. Deploy Serverless (Cloudflare Workers, Cloudflare Pages & Vercel)

No VPS required — the `serverless/` directory provides a zero-dependency Web-Standard TypeScript port of the scoring engine, decoys, and HMAC-SHA256 canary traps (100% cryptographically compatible with the Rust binary):

- **Cloudflare Workers**: reverse proxy with optional Cloudflare KV persistence (`serverless/cloudflare-worker/wrangler.toml`).
- **Cloudflare Pages Functions**: `_middleware.ts` protecting your Pages site directly via `context.next()` or proxying to an origin (`serverless/cloudflare-pages/`).
- **Vercel**: standalone Edge Function reverse proxy (`serverless/vercel/api/[...path].ts` + `vercel.json`) or drop-in Next.js / Vercel Edge Middleware (`serverless/vercel/middleware.example.ts`), with optional Upstash Redis / Vercel KV persistence.

See [`serverless/README.md`](serverless/README.md) for step-by-step deployment instructions and environment variables.


## End-to-End Demo

1. **Run the demo upstream website** (Python stdlib only):
   ```bash
   python3 demo/upstream.py 3000
   ```
2. **Run `agent-trap` in `enforce` mode**:
   ```bash
   cp config.example.toml config.demo.toml
   sed -i 's/mode = "monitor"/mode = "enforce"/' config.demo.toml
   export AGENT_TRAP_CANARY_SECRET="demo-long-random-secret-123"
   ./target/release/agent-trap --config config.demo.toml
   ```
3. **Simulate (a) a normal website visitor**:
   ```bash
   curl -s -A "Mozilla/5.0" http://127.0.0.1:8080/
   ```
4. **Simulate (b) a scanner bot / offensive AI agent**:
   ```bash
   # Touching the /.env honeypot -> straight into the decoy (sticky for trap_ttl_secs)
   curl -s -A "EvilAgent/1.0" http://127.0.0.1:8080/.env | head -n 15

   # Opening the challenge page -> redirected to the playable Tetris game
   curl -s -A "EvilAgent/1.0" http://127.0.0.1:8080/security/challenge | grep -E "canvas|Emergency"

   # Harvesting the canary token from the fake API endpoint
   CANARY=$(curl -s -A "EvilAgent/1.0" http://127.0.0.1:8080/api/v1/config | python3 -c "import sys,json; print(json.load(sys.stdin)['diagnostics']['service_token'])")
   echo "Planted canary: $CANARY"

   # Using the canary token -> webhook alert fires + 403 block for 24 hours
   curl -i -A "EvilAgent/1.0" -H "X-Api-Key: $CANARY" http://127.0.0.1:8080/api/v1/internal/sync
   ```

## Key Configuration (`config.example.toml`)

| Option | Default | Description |
|---|---|---|
| `listen` | `"0.0.0.0:8080"` | Reverse proxy bind address |
| `upstream` | `"http://127.0.0.1:3000"` | Real website URL (`http://` or `https://`) |
| `mode` | `"monitor"` | `"monitor"` (log only) or `"enforce"` (tarpit + decoy + block) |
| `trust_forwarded_for` | `false` | Set `true` only behind a trusted Nginx/Caddy/Cloudflare |
| `hash_ips_in_logs` | `false` | Hash IPs in logs with the canary secret (HMAC) for privacy |
| `scoring.tarpit_threshold` | `30` | Minimum score for the tarpit delay |
| `scoring.trap_threshold` | `60` | Minimum score to enter the decoy |
| `scoring.trap_ttl_secs` | `1800` | How long a session stays trapped before its score resets |
| `alerts.webhook_url` | `""` | Webhook POSTed on canary use (empty = disabled) |
| `admin.token` | `""` | Bearer token for `GET /__trap/metrics` (empty = disabled, path becomes a honeypot) |

> **Warning:** never allowlist `127.0.0.1` if `agent-trap` runs behind a reverse proxy on the same host — every visitor would appear to come from localhost and the firewall would be bypassed entirely.

## Operational Endpoints

- `GET /healthz` — returns `200 ok` without scoring and without being forwarded upstream.
- `GET /__trap/metrics` — returns real-time JSON statistics (`total_requests`, `forwarded`, `tarpitted`, `trapped`, `blocked`, `decoy_interactions`, `canaries_issued`, `canaries_used`, `active_identities`). Requires an `Authorization: Bearer <token>` header; without a valid token, this path acts as a honeypot.

## Local Benchmark

Measured against `demo/upstream.py` on Linux x86_64 (100 consecutive normal requests, release build, 3.6 MB binary):

| Metric | Result |
|---|---|
| Release binary size (stripped) | **3.6 MB** (target `< 6 MB`) |
| Direct-to-upstream latency (p50 / p95) | `0.215 ms` / `0.361 ms` |
| Through `agent-trap` (p50 / p95) | `0.389 ms` / `0.686 ms` |
| Added scoring + proxy overhead (p50) | **`0.174 ms`** (target `< 1 ms`) |
| `/healthz` endpoint (p50 / p95) | `0.136 ms` / `0.237 ms` |

## Known Limitations (v0.1)

- Visitor identity is a signed sticky cookie (falling back to `hash(IP + User-Agent)`), and strong signals (honeypot, payload, traversal, canary) are mirrored into shared per-IP and per-subnet (`/24`, `/64`) score buckets — so rotating User-Agent, dropping cookies, or hopping IPs inside one range no longer resets a trap. Weak signals stay per-identity to protect shared NAT/CGNAT addresses; bucket weights are configurable (`ip_bucket_weight_percent`, `subnet_bucket_weight_percent`).
- State is in-memory only: restarting the process resets scores, traps, and blocks.
- WebSocket is not proxied yet (answered with `501`); route WebSocket paths straight to the upstream in Nginx/Caddy if your website needs them.
- Chunked request bodies over 1 MiB are answered with `413` (large bodies with a `Content-Length` are forwarded without inspection).
- User-Agent-based allowlisting can be spoofed by anyone — prefer IP/CIDR allowlists.
- Upstreams and alert webhooks support `https://` (rustls). TLS termination for visitors remains the job of Nginx/Caddy/Cloudflare.

## Contributing

Contributions are very welcome! Please read `AGENTS.md` and `BRAINSTORM.md` for development guidance and post-MVP feature ideas, and make sure `cargo fmt --check`, `cargo clippy --all-targets -- -D warnings`, and `cargo test` are green before opening a pull request.

## License

Licensed under **Apache-2.0**. See [LICENSE](LICENSE).
