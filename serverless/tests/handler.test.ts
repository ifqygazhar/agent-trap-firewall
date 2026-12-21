import { webcrypto } from "node:crypto";
if (typeof globalThis.crypto === "undefined") {
  Object.defineProperty(globalThis, "crypto", { value: webcrypto });
}
import assert from "node:assert/strict";
import { describe, it } from "node:test";
import {
  CloudflareKVStateStore,
  MemoryStateStore,
  configFromEnv,
  handleRequest,
  type KVNamespaceLike,
  type SecurityEvent,
} from "../core/index.js";
import worker from "../cloudflare-worker/src/index.js";
import { onRequest as pagesOnRequest } from "../cloudflare-pages/functions/_middleware.js";
import vercelMiddleware from "../vercel/middleware.example.js";

function makeConfig() {
  return configFromEnv({
    AGENT_TRAP_UPSTREAM: "https://origin.example.com",
    AGENT_TRAP_MODE: "enforce",
    AGENT_TRAP_CANARY_SECRET: "integration-test-secret-key-999",
    AGENT_TRAP_ADMIN_TOKEN: "admin-secret-token",
    AGENT_TRAP_WEBHOOK_URL: "https://hooks.example.com/alert",
    AGENT_TRAP_TARPIT_DELAY_MS: "0",
    AGENT_TRAP_ALLOWLIST_IPS: "198.51.100.0/24",
  });
}

describe("end-to-end serverless handler & platform adapters", () => {
  it("handles /healthz, /__trap/metrics auth, and unauthenticated metrics honeypot", async () => {
    const cfg = makeConfig();
    const store = new MemoryStateStore();

    const health = await handleRequest(
      new Request("https://edge.example.com/healthz"),
      cfg,
      store,
      { onEvent: () => {} }
    );
    assert.equal(health.status, 200);
    assert.equal(await health.text(), "ok");

    const metricsOk = await handleRequest(
      new Request("https://edge.example.com/__trap/metrics", {
        headers: { authorization: "Bearer admin-secret-token" },
      }),
      cfg,
      store,
      { onEvent: () => {} }
    );
    assert.equal(metricsOk.status, 200);
    const json = (await metricsOk.json()) as { total_requests: number };
    assert.equal(json.total_requests, 1);

    // Unauthenticated /__trap/metrics triggers honeypot trap -> decoy
    const metricsUnauth = await handleRequest(
      new Request("https://edge.example.com/__trap/metrics", {
        headers: {
          "cf-connecting-ip": "203.0.113.77",
          "user-agent": "ReconBot/1.0",
        },
      }),
      cfg,
      store,
      { onEvent: () => {} }
    );
    assert.equal(metricsUnauth.status, 200);
    assert.match(metricsUnauth.headers.get("content-type") ?? "", /text\/html/);
  });

  it("traps attacker into Tetris/JSON decoys, issues canary, and blocks + webhooks on reuse", async () => {
    const cfg = makeConfig();
    const store = new MemoryStateStore();
    const events: SecurityEvent[] = [];
    const webhookCalls: { url: string; body: string }[] = [];
    const bgTasks: Promise<unknown>[] = [];

    const mockFetch: typeof fetch = async (input, init) => {
      const url = typeof input === "string" ? input : input.toString();
      if (url === cfg.alerts.webhookUrl) {
        webhookCalls.push({ url, body: String(init?.body ?? "") });
        return new Response("ok", { status: 200 });
      }
      return new Response("real-upstream-page", {
        status: 200,
        headers: { "content-type": "text/plain" },
      });
    };

    const opts = {
      fetchFn: mockFetch,
      waitUntil: (p: Promise<unknown>) => bgTasks.push(p),
      onEvent: (ev: SecurityEvent) => events.push(ev),
    };

    // 1. Clean human request goes straight to upstream
    const cleanRes = await handleRequest(
      new Request("https://edge.example.com/", {
        headers: {
          "cf-connecting-ip": "203.0.113.10",
          "user-agent": "Mozilla/5.0",
        },
      }),
      cfg,
      store,
      opts
    );
    assert.equal(cleanRes.status, 200);
    assert.equal(await cleanRes.text(), "real-upstream-page");

    // 2. Attacker hits /.env honeypot -> trapped
    const trapRes = await handleRequest(
      new Request("https://edge.example.com/.env", {
        headers: {
          "cf-connecting-ip": "203.0.113.99",
          "user-agent": "EvilAgent/1.0",
        },
      }),
      cfg,
      store,
      opts
    );
    assert.equal(trapRes.status, 200);
    assert.match(await trapRes.text(), /Emergency Access|Operations Admin|Index node/);

    // 3. Attacker opens /security/challenge -> gets playable Tetris decoy
    const tetrisRes = await handleRequest(
      new Request("https://edge.example.com/security/challenge", {
        headers: {
          "cf-connecting-ip": "203.0.113.99",
          "user-agent": "EvilAgent/1.0",
        },
      }),
      cfg,
      store,
      opts
    );
    assert.equal(tetrisRes.status, 200);
    assert.match(await tetrisRes.text(), /<canvas/i);

    // 4. Attacker harvests canary from /api/v1/config fake JSON API
    const apiRes = await handleRequest(
      new Request("https://edge.example.com/api/v1/config", {
        headers: {
          "cf-connecting-ip": "203.0.113.99",
          "user-agent": "EvilAgent/1.0",
        },
      }),
      cfg,
      store,
      opts
    );
    const apiJson = (await apiRes.json()) as {
      diagnostics: { service_token: string };
    };
    const canary = apiJson.diagnostics.service_token;
    assert.ok(canary.startsWith("atf_canary_"));

    // 5. Attacker reuses canary -> 403 Forbidden + webhook alert
    const reuseRes = await handleRequest(
      new Request("https://edge.example.com/api/v1/internal/sync", {
        headers: {
          "cf-connecting-ip": "203.0.113.99",
          "user-agent": "EvilAgent/1.0",
          "x-api-key": canary,
        },
      }),
      cfg,
      store,
      opts
    );
    assert.equal(reuseRes.status, 403);

    await Promise.all(bgTasks);
    assert.equal(webhookCalls.length, 1);
    assert.match(webhookCalls[0]!.body, /"event":"canary_used"/);
    assert.ok(events.some((e) => e.event === "trap_entered"));
    assert.ok(events.some((e) => e.event === "canary_used"));
  });

  it("supports Cloudflare KV state store persistence", async () => {
    const map = new Map<string, string>();
    const kv: KVNamespaceLike = {
      async get(key) {
        const v = map.get(key);
        return v ? JSON.parse(v) : null;
      },
      async put(key, value) {
        map.set(key, value);
      },
    };
    const kvStore = new CloudflareKVStateStore(kv);
    const cfg = makeConfig();

    await handleRequest(
      new Request("https://edge.example.com/.env", {
        headers: {
          "cf-connecting-ip": "203.0.113.55",
          "user-agent": "KvBot/1.0",
        },
      }),
      cfg,
      kvStore,
      { onEvent: () => {} }
    );

    // identity record + shared IP bucket + shared subnet bucket
    assert.equal(map.size, 3);
  });

  it("runs Cloudflare Pages middleware pass-through via context.next()", async () => {
    let nextCalled = false;
    const res = await pagesOnRequest({
      request: new Request("https://site.pages.dev/about", {
        headers: {
          "cf-connecting-ip": "203.0.113.20",
          "user-agent": "Mozilla/5.0",
        },
      }),
      env: {
        AGENT_TRAP_MODE: "enforce",
        AGENT_TRAP_CANARY_SECRET: "pages-test-secret-key-123456",
      },
      waitUntil: () => {},
      next: async () => {
        nextCalled = true;
        return new Response("pages-static-content", { status: 200 });
      },
    });

    assert.equal(nextCalled, true);
    assert.equal(res.status, 200);
    assert.equal(await res.text(), "pages-static-content");
  });

  it("runs Cloudflare Worker entrypoint for /healthz", async () => {
    const res = await worker.fetch(
      new Request("https://worker.example.com/healthz"),
      {
        AGENT_TRAP_UPSTREAM: "https://origin.example.com",
        AGENT_TRAP_MODE: "monitor",
      },
      { waitUntil: () => {} }
    );
    assert.equal(res.status, 200);
    assert.equal(await res.text(), "ok");
  });

  it("runs Vercel Edge Middleware with x-middleware-next pass-through", async () => {
    const prevMode = process.env.AGENT_TRAP_MODE;
    const prevSecret = process.env.AGENT_TRAP_CANARY_SECRET;
    process.env.AGENT_TRAP_MODE = "enforce";
    process.env.AGENT_TRAP_CANARY_SECRET = "vercel-middleware-secret-123456";

    try {
      const clean = await vercelMiddleware(
        new Request("https://app.vercel.app/", {
          headers: {
            "x-vercel-forwarded-for": "203.0.113.30",
            "user-agent": "Mozilla/5.0",
          },
        })
      );
      assert.equal(clean.headers.get("x-middleware-next"), "1");

      const trapped = await vercelMiddleware(
        new Request("https://app.vercel.app/.env", {
          headers: {
            "x-vercel-forwarded-for": "203.0.113.31",
            "user-agent": "EvilBot/1.0",
          },
        })
      );
      assert.equal(trapped.headers.get("x-middleware-next"), null);
      assert.equal(trapped.status, 200);
      assert.match(trapped.headers.get("content-type") ?? "", /text\/html/);
    } finally {
      if (prevMode === undefined) delete process.env.AGENT_TRAP_MODE;
      else process.env.AGENT_TRAP_MODE = prevMode;
      if (prevSecret === undefined) delete process.env.AGENT_TRAP_CANARY_SECRET;
      else process.env.AGENT_TRAP_CANARY_SECRET = prevSecret;
    }
  });
});
