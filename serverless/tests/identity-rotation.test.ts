import { webcrypto } from "node:crypto";
if (typeof globalThis.crypto === "undefined") {
  Object.defineProperty(globalThis, "crypto", { value: webcrypto });
}
import assert from "node:assert/strict";
import { describe, it } from "node:test";
import {
  MemoryStateStore,
  configFromEnv,
  handleRequest,
} from "../core/index.js";

function makeConfig() {
  return configFromEnv({
    AGENT_TRAP_UPSTREAM: "https://origin.example.com",
    AGENT_TRAP_MODE: "enforce",
    AGENT_TRAP_CANARY_SECRET: "test-secret-that-is-long-enough-123",
    AGENT_TRAP_TARPIT_DELAY_MS: "0",
  });
}

const upstreamFetch: typeof fetch = async () =>
  new Response("real website", { status: 200 });

function req(path: string, ip: string, ua: string, cookie?: string) {
  const headers: Record<string, string> = {
    "cf-connecting-ip": ip,
    "user-agent": ua,
  };
  if (cookie) headers.cookie = cookie;
  return new Request(`https://edge.example.com${path}`, { headers });
}

describe("identity rotation resistance", () => {
  it("UA rotation from the same IP stays trapped via the IP bucket", async () => {
    const cfg = makeConfig();
    const store = new MemoryStateStore();
    const opts = { fetchFn: upstreamFetch, onEvent: () => {} };

    const attack = await handleRequest(
      req("/.env", "203.0.113.7", "EvilAgent/1.0"),
      cfg,
      store,
      opts
    );
    assert.match(attack.headers.get("content-type") ?? "", /text\/html/);

    // New UA, no cookie, innocent path — still decoy, not the real site.
    const rotated = await handleRequest(
      req("/", "203.0.113.7", "Mozilla/5.0 (totally legit)"),
      cfg,
      store,
      opts
    );
    assert.notEqual(await rotated.text(), "real website");

    // Different IP and subnet passes through.
    const innocent = await handleRequest(
      req("/", "198.51.100.9", "Mozilla/5.0"),
      cfg,
      store,
      opts
    );
    assert.equal(await innocent.text(), "real website");
  });

  it("sticky cookie keeps identity across IP and UA changes", async () => {
    const cfg = makeConfig();
    const store = new MemoryStateStore();
    const opts = { fetchFn: upstreamFetch, onEvent: () => {} };

    const first = await handleRequest(
      req("/", "203.0.113.20", "Mozilla/5.0"),
      cfg,
      store,
      opts
    );
    const setCookie = first.headers.get("set-cookie") ?? "";
    const cookie = setCookie.split(";")[0]!;
    assert.match(cookie, /^__atf_id=[0-9a-f]{32}\.[0-9a-f]{16}$/);

    // Get trapped under that cookie identity.
    await handleRequest(
      req("/.env", "203.0.113.20", "Mozilla/5.0", cookie),
      cfg,
      store,
      opts
    );

    // Same cookie from a completely different IP/UA: still trapped.
    const moved = await handleRequest(
      req("/", "198.51.100.55", "OtherBrowser/2.0", cookie),
      cfg,
      store,
      opts
    );
    assert.notEqual(await moved.text(), "real website");

    // Forged cookie is ignored and a fresh one is issued.
    const forged = await handleRequest(
      req("/", "198.51.100.56", "Mozilla/5.0", "__atf_id=" + "a".repeat(32) + "." + "b".repeat(16)),
      cfg,
      store,
      opts
    );
    assert.equal(await forged.text(), "real website");
    assert.match(forged.headers.get("set-cookie") ?? "", /__atf_id=/);
  });
});
