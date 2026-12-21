import type { Config, Mode } from "./types.js";

export const DEFAULT_HONEYPOT_PATHS: readonly string[] = [
  "/.env",
  "/.git/config",
  "/wp-admin",
  "/admin-backup",
  "/debug",
  "/phpinfo.php",
  "/.aws/credentials",
];

export type EnvRecord = Record<string, unknown>;

function envStr(env: EnvRecord, key: string): string | undefined {
  const val = env[key];
  return typeof val === "string" ? val : undefined;
}

function parseBool(value: string | undefined, fallback: boolean): boolean {
  if (value === undefined || value.trim() === "") return fallback;
  const v = value.trim().toLowerCase();
  if (v === "true" || v === "1" || v === "yes") return true;
  if (v === "false" || v === "0" || v === "no") return false;
  return fallback;
}

function parsePositiveInt(value: string | undefined, fallback: number): number {
  if (value === undefined || value.trim() === "") return fallback;
  const n = Number.parseInt(value.trim(), 10);
  return Number.isFinite(n) && n > 0 ? n : fallback;
}

function parseNonNegativeInt(value: string | undefined, fallback: number): number {
  if (value === undefined || value.trim() === "") return fallback;
  const n = Number.parseInt(value.trim(), 10);
  return Number.isFinite(n) && n >= 0 ? n : fallback;
}

function parseCsvList(value: string | undefined): string[] {
  if (!value || !value.trim()) return [];
  return value
    .split(",")
    .map((s) => s.trim())
    .filter((s) => s.length > 0);
}

export function defaultConfig(): Config {
  return {
    upstream: "",
    mode: "monitor",
    trustForwardedFor: true,
    hashIpsInLogs: false,
    upstreamRequestTimeoutSecs: 30,
    scoring: {
      windowSecs: 600,
      tarpitThreshold: 30,
      trapThreshold: 60,
      trapTtlSecs: 1800,
      tarpitDelayMs: 3000,
      ipBucketWeightPercent: 100,
      subnetBucketWeightPercent: 50,
      stickyCookie: true,
    },
    allowlist: {
      ips: [],
      userAgents: [],
    },
    honeypot: {
      paths: [...DEFAULT_HONEYPOT_PATHS],
    },
    canary: {
      secret: "change-me-in-production",
    },
    alerts: {
      webhookUrl: "",
    },
    admin: {
      token: "",
    },
  };
}

/**
 * Loads configuration from serverless environment variables (Cloudflare `env`
 * bindings or Vercel `process.env`).
 */
export function configFromEnv(env: EnvRecord): Config {
  const base = defaultConfig();

  const rawMode = (envStr(env, "AGENT_TRAP_MODE") ?? "monitor")
    .trim()
    .toLowerCase();
  const mode: Mode = rawMode === "enforce" ? "enforce" : "monitor";

  const customHoneypots = parseCsvList(envStr(env, "AGENT_TRAP_HONEYPOT_PATHS"));

  return {
    upstream: (
      envStr(env, "AGENT_TRAP_UPSTREAM") ??
      envStr(env, "UPSTREAM_URL") ??
      ""
    ).trim(),
    mode,
    trustForwardedFor: parseBool(
      envStr(env, "AGENT_TRAP_TRUST_FORWARDED_FOR"),
      true
    ),
    hashIpsInLogs: parseBool(envStr(env, "AGENT_TRAP_HASH_IPS_IN_LOGS"), false),
    upstreamRequestTimeoutSecs: parsePositiveInt(
      envStr(env, "AGENT_TRAP_UPSTREAM_TIMEOUT_SECS"),
      base.upstreamRequestTimeoutSecs
    ),
    scoring: {
      windowSecs: parsePositiveInt(
        envStr(env, "AGENT_TRAP_WINDOW_SECS"),
        base.scoring.windowSecs
      ),
      tarpitThreshold: parsePositiveInt(
        envStr(env, "AGENT_TRAP_TARPIT_THRESHOLD"),
        base.scoring.tarpitThreshold
      ),
      trapThreshold: parsePositiveInt(
        envStr(env, "AGENT_TRAP_TRAP_THRESHOLD"),
        base.scoring.trapThreshold
      ),
      trapTtlSecs: parsePositiveInt(
        envStr(env, "AGENT_TRAP_TRAP_TTL_SECS"),
        base.scoring.trapTtlSecs
      ),
      tarpitDelayMs: parseNonNegativeInt(
        envStr(env, "AGENT_TRAP_TARPIT_DELAY_MS"),
        base.scoring.tarpitDelayMs
      ),
      ipBucketWeightPercent: parseNonNegativeInt(
        envStr(env, "AGENT_TRAP_IP_BUCKET_WEIGHT_PERCENT"),
        base.scoring.ipBucketWeightPercent
      ),
      subnetBucketWeightPercent: parseNonNegativeInt(
        envStr(env, "AGENT_TRAP_SUBNET_BUCKET_WEIGHT_PERCENT"),
        base.scoring.subnetBucketWeightPercent
      ),
      stickyCookie: parseBool(
        envStr(env, "AGENT_TRAP_STICKY_COOKIE"),
        base.scoring.stickyCookie
      ),
    },
    allowlist: {
      ips: parseCsvList(envStr(env, "AGENT_TRAP_ALLOWLIST_IPS")),
      userAgents: parseCsvList(envStr(env, "AGENT_TRAP_ALLOWLIST_USER_AGENTS")),
    },
    honeypot: {
      paths: customHoneypots.length > 0 ? customHoneypots : base.honeypot.paths,
    },
    canary: {
      secret: (
        envStr(env, "AGENT_TRAP_CANARY_SECRET") ?? base.canary.secret
      ).trim(),
    },
    alerts: {
      webhookUrl: (envStr(env, "AGENT_TRAP_WEBHOOK_URL") ?? "").trim(),
    },
    admin: {
      token: (envStr(env, "AGENT_TRAP_ADMIN_TOKEN") ?? "").trim(),
    },
  };
}

export function validateConfig(
  cfg: Config,
  opts: { requireUpstream?: boolean } = {}
): string | null {
  if (opts.requireUpstream !== false && !cfg.upstream) {
    return "AGENT_TRAP_UPSTREAM is required in proxy mode (e.g. https://origin.example.com)";
  }
  if (cfg.upstream) {
    try {
      const parsed = new URL(cfg.upstream);
      if (parsed.protocol !== "http:" && parsed.protocol !== "https:") {
        return `unsupported upstream scheme '${parsed.protocol}' (supports http:// and https://)`;
      }
    } catch {
      return `invalid upstream URL '${cfg.upstream}'`;
    }
  }
  if (cfg.scoring.windowSecs <= 0) {
    return "scoring.windowSecs must be > 0";
  }
  if (cfg.scoring.tarpitThreshold <= 0) {
    return "scoring.tarpitThreshold must be > 0";
  }
  if (cfg.scoring.trapThreshold < cfg.scoring.tarpitThreshold) {
    return "scoring.trapThreshold must be >= scoring.tarpitThreshold";
  }
  if (cfg.scoring.trapTtlSecs <= 0) {
    return "scoring.trapTtlSecs must be > 0";
  }
  if (!cfg.canary.secret) {
    return "AGENT_TRAP_CANARY_SECRET must not be empty";
  }
  if (
    cfg.mode === "enforce" &&
    (cfg.canary.secret.length < 16 ||
      cfg.canary.secret.includes("ganti") ||
      cfg.canary.secret.includes("change-me"))
  ) {
    return "AGENT_TRAP_CANARY_SECRET is a placeholder or too short (<16 chars) for enforce mode";
  }
  if (cfg.alerts.webhookUrl) {
    try {
      const wh = new URL(cfg.alerts.webhookUrl);
      if (wh.protocol !== "http:" && wh.protocol !== "https:") {
        return "AGENT_TRAP_WEBHOOK_URL must start with http:// or https://";
      }
    } catch {
      return `invalid AGENT_TRAP_WEBHOOK_URL '${cfg.alerts.webhookUrl}'`;
    }
  }
  return null;
}
