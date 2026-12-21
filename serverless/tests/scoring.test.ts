import assert from "node:assert/strict";
import { describe, it } from "node:test";
import {
  defaultConfig,
  evaluateRequestOnRecord,
  type Config,
  type IdentityRecord,
} from "../core/index.js";

function enforceConfig(): Config {
  const cfg = defaultConfig();
  cfg.upstream = "https://origin.example.com";
  cfg.mode = "enforce";
  cfg.canary.secret = "test-secret-with-more-than-16-chars";
  return cfg;
}

describe("risk scoring engine", () => {
  it("allows normal browser requests", () => {
    const cfg = enforceConfig();
    const { result } = evaluateRequestOnRecord(
      cfg,
      null,
      {
        identityKey: "id-normal",
        method: "GET",
        path: "/",
        query: "",
        userAgent: "Mozilla/5.0",
        bodyPreview: "",
        canaryDetected: false,
        forceHoneypot: false,
      },
      1_000_000
    );

    assert.equal(result.action, "allow");
    assert.equal(result.totalScore, 0);
    assert.deepEqual(result.triggeredRules, []);
  });

  it("tarpits scanner user-agent and traps on honeypot path", () => {
    const cfg = enforceConfig();
    const t0 = 1_000_000;

    const first = evaluateRequestOnRecord(
      cfg,
      null,
      {
        identityKey: "id-scanner",
        method: "GET",
        path: "/products",
        query: "",
        userAgent: "sqlmap/1.7",
        bodyPreview: "",
        canaryDetected: false,
        forceHoneypot: false,
      },
      t0
    );
    assert.equal(first.result.action, "tarpit");
    assert.equal(first.result.totalScore, 30);

    const second = evaluateRequestOnRecord(
      cfg,
      first.record,
      {
        identityKey: "id-scanner",
        method: "GET",
        path: "/.env",
        query: "",
        userAgent: "sqlmap/1.7",
        bodyPreview: "",
        canaryDetected: false,
        forceHoneypot: false,
      },
      t0 + 1000
    );
    assert.equal(second.result.action, "trap");
    assert.equal(second.result.enteredTrapNow, true);

    // Sticky trap persists on benign follow-up request
    const third = evaluateRequestOnRecord(
      cfg,
      second.record,
      {
        identityKey: "id-scanner",
        method: "GET",
        path: "/",
        query: "",
        userAgent: "sqlmap/1.7",
        bodyPreview: "",
        canaryDetected: false,
        forceHoneypot: false,
      },
      t0 + 2000
    );
    assert.equal(third.result.action, "trap");
    assert.equal(third.result.alreadyTrapped, true);
  });

  it("never traps or blocks in monitor mode", () => {
    const cfg = enforceConfig();
    cfg.mode = "monitor";

    const res = evaluateRequestOnRecord(
      cfg,
      null,
      {
        identityKey: "id-mon",
        method: "GET",
        path: "/.env",
        query: "",
        userAgent: "EvilBot/1.0",
        bodyPreview: "",
        canaryDetected: false,
        forceHoneypot: false,
      },
      1_000_000
    );

    assert.equal(res.result.rawAction, "trap");
    assert.equal(res.result.action, "allow");
  });

  it("blocks for 24h when canary token is reused", () => {
    const cfg = enforceConfig();
    let rec: IdentityRecord | null = null;
    const t0 = 5_000_000;

    const canaryHit = evaluateRequestOnRecord(
      cfg,
      rec,
      {
        identityKey: "id-canary",
        method: "GET",
        path: "/api/v1/internal/sync",
        query: "",
        userAgent: "EvilAgent/1.0",
        bodyPreview: "",
        canaryDetected: true,
        forceHoneypot: false,
      },
      t0
    );
    rec = canaryHit.record;
    assert.equal(canaryHit.result.action, "blocked");
    assert.ok(canaryHit.result.triggeredRules.includes("canary_used"));

    // Subsequent clean request remains blocked
    const next = evaluateRequestOnRecord(
      cfg,
      rec,
      {
        identityKey: "id-canary",
        method: "GET",
        path: "/",
        query: "",
        userAgent: "EvilAgent/1.0",
        bodyPreview: "",
        canaryDetected: false,
        forceHoneypot: false,
      },
      t0 + 60_000
    );
    assert.equal(next.result.action, "blocked");
  });
});
