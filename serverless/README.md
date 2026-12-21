# Serverless Deployment (Cloudflare Workers, Cloudflare Pages & Vercel)

`serverless/` provides a **zero-runtime-dependency, Web-Standard TypeScript** port of Agent Trap Firewall's core engine with full behavioral and cryptographic parity with the Rust VPS binary:

- Identical risk scoring rules, thresholds, cooldowns, and TTLs (`tarpit_threshold=30`, `trap_threshold=60`, `window_secs=600`, `trap_ttl_secs=1800`, 24-hour canary block).
- Identical HMAC-SHA256 canary token format (`atf_canary_<12-hex-id>_<16-hex-sig>`) via Web Crypto API — tokens issued by the Rust binary and serverless adapters are mutually verifiable when sharing `AGENT_TRAP_CANARY_SECRET`.
- Shared HTML decoy templates synced directly from `/assets` (`tetris.html`, `fake-admin.html`, `labyrinth.html`) plus the procedural JSON API decoy.
- Pluggable state backends: in-memory isolate fallback, **Cloudflare KV**, or **Upstash Redis / Vercel KV** (REST API) for sticky traps and 24-hour blocks across edge PoPs.

---

## 1. Cloudflare Workers (Reverse Proxy)

Deploy as a reverse proxy sitting in front of any origin (`http://` or `https://`):

```bash
cd serverless/cloudflare-worker
# Edit wrangler.toml -> set AGENT_TRAP_UPSTREAM and AGENT_TRAP_MODE
npx wrangler secret put AGENT_TRAP_CANARY_SECRET
npx wrangler secret put AGENT_TRAP_ADMIN_TOKEN   # optional, enables GET /__trap/metrics
npx wrangler secret put AGENT_TRAP_WEBHOOK_URL   # optional, Discord/Slack/custom webhook
npx wrangler deploy
```

### Persistent state with Cloudflare KV (Recommended for Production)

```bash
npx wrangler kv namespace create AGENT_TRAP_KV
```

Uncomment the `[[kv_namespaces]]` block in `serverless/cloudflare-worker/wrangler.toml` and paste the namespace `id`.

---

## 2. Cloudflare Pages Functions (Direct Site Protection or Proxy)

To protect an existing Cloudflare Pages site directly (without an external upstream):

1. Copy `serverless/cloudflare-pages/functions/_middleware.ts` into your Pages project's `functions/_middleware.ts` (and point its import to `serverless/core/index.js`).
2. Leave `AGENT_TRAP_UPSTREAM` empty — clean visitors pass straight through via `context.next()`, while scanners and offensive AI agents are tarpitted, trapped in decoys, or blocked.
3. Configure environment variables (`AGENT_TRAP_MODE`, `AGENT_TRAP_CANARY_SECRET`, and optional `AGENT_TRAP_KV` binding) in the Cloudflare Pages dashboard or `wrangler.toml`.

If you set `AGENT_TRAP_UPSTREAM`, Pages Functions will reverse-proxy clean traffic to that origin instead.

---

## 3. Vercel

### Option A: Standalone Reverse Proxy (Vercel Edge Function)

Deploy `serverless/vercel` as a Vercel project:

1. Point Vercel's Root Directory to `serverless/vercel` (or copy `api/[...path].ts` and `vercel.json` into your project).
2. Set environment variables in Vercel Project Settings:
   - `AGENT_TRAP_UPSTREAM=https://your-origin.example.com`
   - `AGENT_TRAP_MODE=monitor` (switch to `enforce` after verifying logs)
   - `AGENT_TRAP_CANARY_SECRET=<random-secret-at-least-16-chars>`
   - Optional: `UPSTASH_REDIS_REST_URL` + `UPSTASH_REDIS_REST_TOKEN` (or Vercel KV's `KV_REST_API_URL` + `KV_REST_API_TOKEN`) for persistent state across edge regions.
3. Deploy with `npx vercel --prod`.

### Option B: Drop-in Vercel / Next.js Edge Middleware

To protect an existing Next.js or Vercel app directly:

1. Copy `serverless/vercel/middleware.example.ts` to `middleware.ts` in your project root and adjust the import path to `serverless/core/index.js`.
2. Set `AGENT_TRAP_MODE`, `AGENT_TRAP_CANARY_SECRET`, and optional Upstash/Vercel KV env vars.
3. Clean requests receive `x-middleware-next: 1` and proceed straight to your app routes; attackers are diverted into decoys or blocked at the edge.

---

## Environment Variables

| Variable | Default | Description |
|---|---|---|
| `AGENT_TRAP_UPSTREAM` | `""` | Origin URL (`http://` or `https://`). Required in reverse-proxy mode; omit for Pages/Vercel Middleware pass-through. |
| `AGENT_TRAP_MODE` | `"monitor"` | `"monitor"` (log only) or `"enforce"` (tarpit + decoy + 24h canary block) |
| `AGENT_TRAP_CANARY_SECRET` | `"change-me-in-production"` | HMAC-SHA256 secret (must be >= 16 chars & non-placeholder in `enforce` mode) |
| `AGENT_TRAP_ADMIN_TOKEN` | `""` | Bearer token for `GET /__trap/metrics` (empty = disabled, path becomes a honeypot) |
| `AGENT_TRAP_WEBHOOK_URL` | `""` | Webhook URL POSTed on canary reuse (non-blocking via `waitUntil`) |
| `AGENT_TRAP_TRUST_FORWARDED_FOR` | `"true"` | Trust `X-Forwarded-For` / `X-Real-IP` when platform headers are absent |
| `AGENT_TRAP_HASH_IPS_IN_LOGS` | `"false"` | Hash visitor IPs in JSON logs using HMAC-SHA256 |
| `AGENT_TRAP_WINDOW_SECS` | `"600"` | Sliding scoring window in seconds |
| `AGENT_TRAP_TARPIT_THRESHOLD` | `"30"` | Minimum score for tarpit delay |
| `AGENT_TRAP_TRAP_THRESHOLD` | `"60"` | Minimum score to enter the decoy trap |
| `AGENT_TRAP_TRAP_TTL_SECS` | `"1800"` | Sticky trap duration in seconds |
| `AGENT_TRAP_TARPIT_DELAY_MS` | `"3000"` | Delay in ms applied to tarpitted requests |
| `AGENT_TRAP_IP_BUCKET_WEIGHT_PERCENT` | `"100"` | % of strong-signal points mirrored into the per-IP bucket (UA-rotation resistance) |
| `AGENT_TRAP_SUBNET_BUCKET_WEIGHT_PERCENT` | `"50"` | % mirrored into the per-subnet bucket (/24, /64) |
| `AGENT_TRAP_STICKY_COOKIE` | `"true"` | Signed sticky cookie so identity survives IP/UA changes |
| `AGENT_TRAP_ALLOWLIST_IPS` | `""` | Comma-separated IPv4/IPv6 addresses or CIDRs to bypass scoring |
| `AGENT_TRAP_ALLOWLIST_USER_AGENTS` | `""` | Comma-separated User-Agent substrings to bypass scoring |
| `AGENT_TRAP_HONEYPOT_PATHS` | *(default 7 paths)* | Comma-separated custom honeypot paths |
| `UPSTASH_REDIS_REST_URL` / `KV_REST_API_URL` | `""` | Optional Upstash Redis / Vercel KV REST endpoint for distributed state |
| `UPSTASH_REDIS_REST_TOKEN` / `KV_REST_API_TOKEN` | `""` | Optional Upstash Redis / Vercel KV REST bearer token |

## Local Development & Testing

```bash
cd serverless
npm install
npm run sync-assets   # Syncs HTML decoys from ../assets/*.html
npm run typecheck     # Strict TypeScript check
npm test              # Runs full unit & integration test suite
```
