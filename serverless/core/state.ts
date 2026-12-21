import type {
  IdentityRecord,
  MetricField,
  MetricsSnapshot,
  StateStore,
} from "./types.js";

export function createIdentityRecord(nowMs: number): IdentityRecord {
  return {
    scoreEvents: [],
    trappedUntilMs: null,
    blockedUntilMs: null,
    requestTimestampsMs: [],
    sensitivePaths: {},
    loginPostTimestampsMs: [],
    totalRequests: 0,
    firstSeenMs: nowMs,
    lastSeenMs: nowMs,
    issuedCanary: null,
    ruleLastAwardedMs: {},
  };
}

export function pruneIdentityRecord(
  rec: IdentityRecord,
  nowMs: number,
  windowMs: number
): void {
  rec.scoreEvents = rec.scoreEvents.filter(
    (ev) => nowMs - ev.atMs <= windowMs
  );

  const oneMinMs = 60_000;
  rec.requestTimestampsMs = rec.requestTimestampsMs.filter(
    (ts) => nowMs - ts <= oneMinMs
  );
  rec.loginPostTimestampsMs = rec.loginPostTimestampsMs.filter(
    (ts) => nowMs - ts <= oneMinMs
  );

  for (const [path, ts] of Object.entries(rec.sensitivePaths)) {
    if (nowMs - ts > oneMinMs) {
      delete rec.sensitivePaths[path];
    }
  }

  if (rec.trappedUntilMs !== null && nowMs >= rec.trappedUntilMs) {
    rec.trappedUntilMs = null;
    rec.scoreEvents = [];
  }
  if (rec.blockedUntilMs !== null && nowMs >= rec.blockedUntilMs) {
    rec.blockedUntilMs = null;
  }
}

export function awardWithCooldown(
  rec: IdentityRecord,
  ruleId: string,
  nowMs: number,
  cooldownMs: number
): boolean {
  const last = rec.ruleLastAwardedMs[ruleId];
  if (last !== undefined && nowMs - last < cooldownMs) {
    return false;
  }
  rec.ruleLastAwardedMs[ruleId] = nowMs;
  return true;
}

export function currentScore(rec: IdentityRecord): number {
  let sum = 0;
  for (const ev of rec.scoreEvents) {
    sum += ev.points;
  }
  return sum;
}

export function isTrapped(rec: IdentityRecord, nowMs: number): boolean {
  return rec.trappedUntilMs !== null && nowMs < rec.trappedUntilMs;
}

export function isBlocked(rec: IdentityRecord, nowMs: number): boolean {
  return rec.blockedUntilMs !== null && nowMs < rec.blockedUntilMs;
}

/**
 * In-memory state store for single-isolate serverless execution or local tests.
 * Note: serverless isolates may recycle between cold starts; attach Cloudflare KV
 * or Upstash Redis for persistent cross-PoP traps and 24h blocks.
 */
export class MemoryStateStore implements StateStore {
  private readonly records = new Map<string, { record: IdentityRecord; expiresAtMs: number }>();
  private readonly maxIdentities: number;
  private readonly metrics: Record<MetricField, number> = {
    total_requests: 0,
    forwarded: 0,
    tarpitted: 0,
    trapped: 0,
    blocked: 0,
    decoy_interactions: 0,
    canaries_issued: 0,
    canaries_used: 0,
    upstream_errors: 0,
  };

  constructor(maxIdentities = 10_000) {
    this.maxIdentities = maxIdentities;
  }

  async getIdentity(key: string): Promise<IdentityRecord | null> {
    const entry = this.records.get(key);
    if (!entry) return null;
    if (Date.now() > entry.expiresAtMs) {
      this.records.delete(key);
      return null;
    }
    return structuredClone(entry.record);
  }

  async setIdentity(
    key: string,
    record: IdentityRecord,
    ttlSecs: number
  ): Promise<void> {
    if (!this.records.has(key) && this.records.size >= this.maxIdentities) {
      let oldestKey: string | null = null;
      let oldestSeen = Infinity;
      for (const [k, v] of this.records.entries()) {
        if (v.record.lastSeenMs < oldestSeen) {
          oldestSeen = v.record.lastSeenMs;
          oldestKey = k;
        }
      }
      if (oldestKey !== null) {
        this.records.delete(oldestKey);
      }
    }
    this.records.set(key, {
      record: structuredClone(record),
      expiresAtMs: Date.now() + ttlSecs * 1000,
    });
  }

  async incrementMetric(field: MetricField): Promise<void> {
    this.metrics[field] += 1;
  }

  async getMetricsSnapshot(): Promise<MetricsSnapshot> {
    return {
      ...this.metrics,
      active_identities: this.records.size,
    };
  }
}

/**
 * Minimal subset of Cloudflare Workers KVNamespace required by Agent Trap.
 */
export interface KVNamespaceLike {
  get(key: string, type: "json"): Promise<unknown>;
  put(
    key: string,
    value: string,
    options?: { expirationTtl?: number }
  ): Promise<void>;
}

/**
 * Cloudflare KV-backed distributed state store for sticky traps and 24-hour
 * canary blocks across edge locations. Metrics remain lightweight per-isolate.
 */
export class CloudflareKVStateStore implements StateStore {
  private readonly kv: KVNamespaceLike;
  private readonly prefix: string;
  private readonly localMetrics = new MemoryStateStore(1000);

  constructor(kv: KVNamespaceLike, prefix = "atf:id:") {
    this.kv = kv;
    this.prefix = prefix;
  }

  async getIdentity(key: string): Promise<IdentityRecord | null> {
    try {
      const data = await this.kv.get(`${this.prefix}${key}`, "json");
      return (data as IdentityRecord | null) ?? null;
    } catch {
      return null;
    }
  }

  async setIdentity(
    key: string,
    record: IdentityRecord,
    ttlSecs: number
  ): Promise<void> {
    // Cloudflare KV minimum expirationTtl is 60 seconds
    const clampedTtl = Math.max(60, Math.ceil(ttlSecs));
    await this.kv.put(`${this.prefix}${key}`, JSON.stringify(record), {
      expirationTtl: clampedTtl,
    });
  }

  async incrementMetric(field: MetricField): Promise<void> {
    await this.localMetrics.incrementMetric(field);
  }

  async getMetricsSnapshot(): Promise<MetricsSnapshot> {
    return this.localMetrics.getMetricsSnapshot();
  }
}

/**
 * Upstash Redis / Vercel KV REST API state store (works in both Vercel Edge
 * Functions/Middleware and Cloudflare Workers without TCP sockets).
 */
export class UpstashRedisStateStore implements StateStore {
  private readonly restUrl: string;
  private readonly restToken: string;
  private readonly prefix: string;
  private readonly fetchFn: typeof fetch;
  private readonly localMetrics = new MemoryStateStore(1000);

  constructor(opts: {
    url: string;
    token: string;
    prefix?: string;
    fetchFn?: typeof fetch;
  }) {
    this.restUrl = opts.url.replace(/\/+$/, "");
    this.restToken = opts.token;
    this.prefix = opts.prefix ?? "atf:id:";
    this.fetchFn = opts.fetchFn ?? fetch;
  }

  private async command(args: (string | number)[]): Promise<unknown> {
    const res = await this.fetchFn(this.restUrl, {
      method: "POST",
      headers: {
        Authorization: `Bearer ${this.restToken}`,
        "Content-Type": "application/json",
      },
      body: JSON.stringify(args),
    });
    if (!res.ok) {
      throw new Error(`Upstash Redis HTTP ${res.status}`);
    }
    const payload = (await res.json()) as { result?: unknown };
    return payload.result ?? null;
  }

  async getIdentity(key: string): Promise<IdentityRecord | null> {
    try {
      const raw = await this.command(["GET", `${this.prefix}${key}`]);
      if (typeof raw !== "string" || !raw) return null;
      return JSON.parse(raw) as IdentityRecord;
    } catch {
      return null;
    }
  }

  async setIdentity(
    key: string,
    record: IdentityRecord,
    ttlSecs: number
  ): Promise<void> {
    const ex = Math.max(60, Math.ceil(ttlSecs));
    await this.command([
      "SET",
      `${this.prefix}${key}`,
      JSON.stringify(record),
      "EX",
      ex,
    ]);
  }

  async incrementMetric(field: MetricField): Promise<void> {
    await this.localMetrics.incrementMetric(field);
  }

  async getMetricsSnapshot(): Promise<MetricsSnapshot> {
    return this.localMetrics.getMetricsSnapshot();
  }
}
