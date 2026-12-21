import { webcrypto } from "node:crypto";
if (typeof globalThis.crypto === "undefined") {
  Object.defineProperty(globalThis, "crypto", { value: webcrypto });
}
import assert from "node:assert/strict";
import { describe, it } from "node:test";
import {
  CANARY_PREFIX,
  computeIdentityKey,
  detectValidCanary,
  generateCanary,
  ipMatchesCidr,
  verifyCanary,
} from "../core/index.js";

describe("canary & identity cryptography", () => {
  it("generates, verifies, and detects embedded canary tokens", async () => {
    const secret = "super-secret-key-123456";
    const token = await generateCanary(secret, "ident-123");

    assert.ok(token.startsWith(CANARY_PREFIX));
    assert.ok((await verifyCanary(secret, token)) !== null);
    assert.equal(await verifyCanary("wrong-secret-123456", token), null);

    const embedded = `Authorization: Bearer ${token} extra`;
    assert.ok((await detectValidCanary(secret, embedded)) !== null);
    assert.equal(await detectValidCanary("wrong-secret", embedded), null);
  });

  it("produces deterministic 32-char hex identity keys", async () => {
    const k1 = await computeIdentityKey("203.0.113.5", "Mozilla/5.0");
    const k2 = await computeIdentityKey("203.0.113.5", "Mozilla/5.0");
    const k3 = await computeIdentityKey("203.0.113.6", "Mozilla/5.0");

    assert.equal(k1.length, 32);
    assert.equal(k1, k2);
    assert.notEqual(k1, k3);
  });

  it("matches IPv4 and IPv6 CIDRs accurately", () => {
    assert.equal(ipMatchesCidr("198.51.100.42", "198.51.100.0/24"), true);
    assert.equal(ipMatchesCidr("198.51.101.42", "198.51.100.0/24"), false);
    assert.equal(ipMatchesCidr("203.0.113.10", "203.0.113.10"), true);
    assert.equal(ipMatchesCidr("2001:db8::1", "2001:db8::/32"), true);
    assert.equal(ipMatchesCidr("2001:db9::1", "2001:db8::/32"), false);
  });
});
