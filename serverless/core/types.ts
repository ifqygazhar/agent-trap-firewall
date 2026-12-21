export type Mode = "monitor" | "enforce";

export type Action = "allow" | "tarpit" | "trap" | "blocked";

export interface ScoringConfig {
  windowSecs: number;
  tarpitThreshold: number;
  trapThreshold: number;
  trapTtlSecs: number;
  tarpitDelayMs: number;
  ipBucketWeightPercent: number;
  subnetBucketWeightPercent: number;
  stickyCookie: boolean;
}

export interface AllowlistConfig {
  ips: string[];
  userAgents: string[];
}

export interface HoneypotConfig {
  paths: string[];
}

export interface CanaryConfig {
  secret: string;
}

export interface AlertsConfig {
  webhookUrl: string;
}

export interface AdminConfig {
  token: string;
}

export interface Config {
  upstream: string;
  mode: Mode;
  trustForwardedFor: boolean;
  hashIpsInLogs: boolean;
  upstreamRequestTimeoutSecs: number;
  scoring: ScoringConfig;
  allowlist: AllowlistConfig;
  honeypot: HoneypotConfig;
  canary: CanaryConfig;
  alerts: AlertsConfig;
  admin: AdminConfig;
}

export interface ScoreEvent {
  ruleId: string;
  points: number;
  atMs: number;
}

export interface IdentityRecord {
  scoreEvents: ScoreEvent[];
  trappedUntilMs: number | null;
  blockedUntilMs: number | null;
  requestTimestampsMs: number[];
  sensitivePaths: Record<string, number>;
  loginPostTimestampsMs: number[];
  totalRequests: number;
  firstSeenMs: number;
  lastSeenMs: number;
  issuedCanary: string | null;
  ruleLastAwardedMs: Record<string, number>;
}

export interface MetricsSnapshot {
  total_requests: number;
  forwarded: number;
  tarpitted: number;
  trapped: number;
  blocked: number;
  decoy_interactions: number;
  canaries_issued: number;
  canaries_used: number;
  upstream_errors: number;
  active_identities: number;
}

export type MetricField =
  | "total_requests"
  | "forwarded"
  | "tarpitted"
  | "trapped"
  | "blocked"
  | "decoy_interactions"
  | "canaries_issued"
  | "canaries_used"
  | "upstream_errors";

export interface SecurityEvent {
  ts: string;
  event: string;
  identity: string;
  ip: string;
  score: number;
  rules: string[];
  path: string;
  method: string;
}

export interface EvalInput {
  identityKey: string;
  method: string;
  path: string;
  query: string;
  userAgent: string;
  bodyPreview: string;
  canaryDetected: boolean;
  forceHoneypot: boolean;
}

export interface EvalResult {
  action: Action;
  rawAction: Action;
  totalScore: number;
  triggeredRules: string[];
  enteredTrapNow: boolean;
  alreadyTrapped: boolean;
  strongPoints: number;
}

export interface StateStore {
  getIdentity(key: string): Promise<IdentityRecord | null>;
  setIdentity(key: string, record: IdentityRecord, ttlSecs: number): Promise<void>;
  incrementMetric(field: MetricField): Promise<void>;
  getMetricsSnapshot(): Promise<MetricsSnapshot>;
}

export interface HandlerOptions {
  /**
   * Optional custom forwarder used by Cloudflare Pages (`context.next()`) or
   * Vercel Edge Middleware (`NextResponse.next()`) when protecting an app
   * directly instead of reverse-proxying to an external `config.upstream`.
   */
  forwardRequest?: (request: Request) => Promise<Response>;
  /**
   * Non-blocking background task scheduler (`ctx.waitUntil` / `event.waitUntil`).
   */
  waitUntil?: (promise: Promise<unknown>) => void;
  /**
   * Custom fetch implementation (defaults to global `fetch`, useful for testing).
   */
  fetchFn?: typeof fetch;
  /**
   * Custom clock (defaults to `Date.now`, useful for deterministic tests).
   */
  nowFn?: () => number;
  /**
   * Custom sleep function (defaults to `setTimeout`, useful for tests).
   */
  sleepFn?: (ms: number) => Promise<void>;
  /**
   * Custom event sink (defaults to `console.log` JSON line).
   */
  onEvent?: (event: SecurityEvent) => void;
}
