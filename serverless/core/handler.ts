import { detectValidCanary, generateCanary } from "./canary.js";
import { validateConfig } from "./config.js";
import { serveDecoy } from "./decoy.js";
import { emitEvent, utcNowIso8601 } from "./events.js";
import {
  computeIdentityKey,
  constantTimeEqual,
  extractClientIp,
  extractStickyCookie,
  extractUserAgent,
  formatIpForLog,
  ipBucketKey,
  isAllowlisted,
  issueStickyCookie,
  STICKY_COOKIE_NAME,
  stickyCookieIdentityKey,
  subnetBucketKey,
} from "./identity.js";
import { BLOCK_TTL_MS, evaluateRequestOnRecord } from "./scoring.js";
import {
  createIdentityRecord,
  currentScore,
  isBlocked,
  isTrapped,
  pruneIdentityRecord,
} from "./state.js";
import type { Config, EvalResult, HandlerOptions, IdentityRecord, StateStore } from "./types.js";

export const MAX_INSPECT_BODY_BYTES = 1024 * 1024;

const HOP_BY_HOP_HEADERS = new Set([
  "connection",
  "keep-alive",
  "proxy-authenticate",
  "proxy-authorization",
  "te",
  "trailers",
  "transfer-encoding",
  "upgrade",
]);

function stripHopByHop(headers: Headers): Headers {
  const out = new Headers(headers);
  const conn = out.get("connection");
  if (conn) {
    for (const part of conn.split(",")) {
      const name = part.trim().toLowerCase();
      if (name) out.delete(name);
    }
  }
  for (const h of HOP_BY_HOP_HEADERS) {
    out.delete(h);
  }
  return out;
}

function isWebsocketUpgrade(headers: Headers): boolean {
  return (headers.get("upgrade") ?? "").toLowerCase() === "websocket";
}

function checkAdminAuth(headers: Headers, expectedToken: string): boolean {
  if (!expectedToken.trim()) return false;
  const auth = headers.get("authorization");
  if (!auth || !auth.startsWith("Bearer ")) return false;
  const token = auth.slice("Bearer ".length);
  return constantTimeEqual(token, expectedToken);
}

function textResponse(status: number, message: string): Response {
  return new Response(message, {
    status,
    headers: { "content-type": "text/plain; charset=utf-8" },
  });
}

async function scanCanaryInHeaders(
  secret: string,
  headers: Headers
): Promise<boolean> {
  const values: string[] = [];
  headers.forEach((value) => values.push(value));
  for (const value of values) {
    if ((await detectValidCanary(secret, value)) !== null) {
      return true;
    }
  }
  return false;
}

type BodyReadResult =
  | { kind: "none" }
  | { kind: "buffered"; bytes: Uint8Array; preview: string }
  | { kind: "streaming" }
  | { kind: "too_large" };

async function maybeBufferBody(request: Request): Promise<BodyReadResult> {
  const method = request.method.toUpperCase();
  if (method === "GET" || method === "HEAD" || request.body === null) {
    return { kind: "none" };
  }

  const contentLengthHeader = request.headers.get("content-length");
  if (contentLengthHeader !== null) {
    const parsed = Number.parseInt(contentLengthHeader, 10);
    if (Number.isFinite(parsed) && parsed > MAX_INSPECT_BODY_BYTES) {
      return { kind: "streaming" };
    }
  }

  const reader = request.body.getReader();
  const chunks: Uint8Array[] = [];
  let total = 0;

  try {
    while (true) {
      const { done, value } = await reader.read();
      if (done) break;
      if (value) {
        total += value.byteLength;
        if (total > MAX_INSPECT_BODY_BYTES) {
          await reader.cancel().catch(() => {});
          return { kind: "too_large" };
        }
        chunks.push(value);
      }
    }
  } catch {
    return { kind: "too_large" };
  }

  const merged = new Uint8Array(total);
  let offset = 0;
  for (const chunk of chunks) {
    merged.set(chunk, offset);
    offset += chunk.byteLength;
  }
  const preview = new TextDecoder("utf-8", { fatal: false }).decode(merged);
  return { kind: "buffered", bytes: merged, preview };
}

function buildUpstreamUrl(upstreamBase: string, originalUrl: URL): string {
  const base = upstreamBase.replace(/\/+$/, "");
  return `${base}${originalUrl.pathname}${originalUrl.search}`;
}

async function forwardToUpstream(
  request: Request,
  bodyState: BodyReadResult,
  clientIp: string,
  config: Config,
  store: StateStore,
  options: HandlerOptions,
  nowMs: number
): Promise<Response> {
  const url = new URL(request.url);

  if (options.forwardRequest) {
    try {
      const forwardedReq =
        bodyState.kind === "buffered"
          ? new Request(request.url, {
              method: request.method,
              headers: request.headers,
              body: bodyState.bytes as BodyInit,
            })
          : request;
      const res = await options.forwardRequest(forwardedReq);
      await store.incrementMetric("forwarded");
      return res;
    } catch {
      await store.incrementMetric("upstream_errors");
      emitEvent(
        {
          ts: utcNowIso8601(nowMs),
          event: "upstream_error",
          identity: "",
          ip: await formatIpForLog(clientIp, config),
          score: 0,
          rules: ["upstream_error"],
          path: url.pathname,
          method: request.method,
        },
        {
          sendWebhook: false,
          webhookUrl: config.alerts.webhookUrl,
          waitUntil: options.waitUntil,
          fetchFn: options.fetchFn,
          sleepFn: options.sleepFn,
          onEvent: options.onEvent,
        }
      );
      return textResponse(502, "Bad Gateway\n");
    }
  }

  if (isWebsocketUpgrade(request.headers)) {
    return textResponse(501, "Not Implemented\n");
  }

  const targetUrl = buildUpstreamUrl(config.upstream, url);
  const targetParsed = new URL(targetUrl);
  const originalHost = request.headers.get("host");

  const headers = stripHopByHop(request.headers);
  headers.set("host", targetParsed.host);

  const existingXff = headers.get("x-forwarded-for");
  headers.set(
    "x-forwarded-for",
    existingXff ? `${existingXff}, ${clientIp}` : clientIp
  );

  const forwardedProto = config.trustForwardedFor
    ? request.headers.get("x-forwarded-proto") === "https" ||
      url.protocol === "https:"
      ? "https"
      : "http"
    : url.protocol === "https:"
      ? "https"
      : "http";
  headers.set("x-forwarded-proto", forwardedProto);

  if (originalHost) {
    headers.set("x-forwarded-host", originalHost);
  }

  const controller = new AbortController();
  const timeoutMs = config.upstreamRequestTimeoutSecs * 1000;
  const timer = setTimeout(() => controller.abort(), timeoutMs);

  const fetchFn = options.fetchFn ?? fetch;

  try {
    const init: RequestInit = {
      method: request.method,
      headers,
      redirect: "manual",
      signal: controller.signal,
    };

    if (bodyState.kind === "buffered") {
      init.body = bodyState.bytes as BodyInit;
    } else if (bodyState.kind === "streaming") {
      init.body = request.body;
    }

    const upstreamRes = await fetchFn(targetUrl, init);
    const outHeaders = stripHopByHop(upstreamRes.headers);
    await store.incrementMetric("forwarded");
    return new Response(upstreamRes.body, {
      status: upstreamRes.status,
      statusText: upstreamRes.statusText,
      headers: outHeaders,
    });
  } catch {
    await store.incrementMetric("upstream_errors");
    emitEvent(
      {
        ts: utcNowIso8601(nowMs),
        event: "upstream_error",
        identity: "",
        ip: await formatIpForLog(clientIp, config),
        score: 0,
        rules: ["upstream_error"],
        path: url.pathname,
        method: request.method,
      },
      {
        sendWebhook: false,
        webhookUrl: config.alerts.webhookUrl,
        waitUntil: options.waitUntil,
        fetchFn: options.fetchFn,
        sleepFn: options.sleepFn,
        onEvent: options.onEvent,
      }
    );
    return textResponse(502, "Bad Gateway\n");
  } finally {
    clearTimeout(timer);
  }
}

/**
 * Web-standard request handler for Agent Trap Firewall.
 * Runs identically on Cloudflare Workers, Cloudflare Pages Functions,
 * Vercel Edge Functions, Vercel Edge Middleware, and Node.js 18+.
 */
export async function handleRequest(
  request: Request,
  config: Config,
  store: StateStore,
  options: HandlerOptions = {}
): Promise<Response> {
  const configError = validateConfig(config, {
    requireUpstream: !options.forwardRequest,
  });
  if (configError) {
    return textResponse(500, `Agent Trap misconfigured: ${configError}\n`);
  }

  const url = new URL(request.url);
  const path = url.pathname;
  const query = url.search.startsWith("?") ? url.search.slice(1) : "";
  const method = request.method.toUpperCase();

  // /healthz returns 200 ok without scoring or forwarding
  if (path === "/healthz" && method === "GET") {
    return textResponse(200, "ok");
  }

  await store.incrementMetric("total_requests");

  // Protected admin metrics endpoint; without valid Bearer token, treat as honeypot
  let forceHoneypot = false;
  if (path === "/__trap/metrics") {
    if (checkAdminAuth(request.headers, config.admin.token)) {
      const snapshot = await store.getMetricsSnapshot();
      return new Response(JSON.stringify(snapshot), {
        status: 200,
        headers: { "content-type": "application/json; charset=utf-8" },
      });
    }
    forceHoneypot = true;
  }

  const nowMs = (options.nowFn ?? Date.now)();
  const sleepFn =
    options.sleepFn ??
    ((ms: number) => new Promise<void>((resolve) => setTimeout(resolve, ms)));

  const clientIp = extractClientIp(request.headers, config.trustForwardedFor);
  const userAgent = extractUserAgent(request.headers);
  let setCookie: string | null = null;
  let identityKey: string;
  if (config.scoring.stickyCookie) {
    const cookieValue = extractStickyCookie(request.headers);
    const fromCookie = cookieValue
      ? await stickyCookieIdentityKey(config.canary.secret, cookieValue)
      : null;
    if (fromCookie) {
      identityKey = fromCookie;
    } else {
      const value = await issueStickyCookie(config.canary.secret);
      identityKey =
        (await stickyCookieIdentityKey(config.canary.secret, value)) ??
        (await computeIdentityKey(clientIp, userAgent));
      setCookie = `${STICKY_COOKIE_NAME}=${value}; Path=/; Max-Age=2592000; HttpOnly; SameSite=Lax`;
    }
  } else {
    identityKey = await computeIdentityKey(clientIp, userAgent);
  }
  const ipBucket = await ipBucketKey(clientIp);
  const subnetBucket = await subnetBucketKey(clientIp);
  const withCookie = (res: Response): Response => {
    if (!setCookie) return res;
    const headers = new Headers(res.headers);
    headers.append("set-cookie", setCookie);
    return new Response(res.body, {
      status: res.status,
      statusText: res.statusText,
      headers,
    });
  };
  const ipForLog = await formatIpForLog(clientIp, config);
  const allowlisted = isAllowlisted(clientIp, userAgent, config.allowlist);

  const bodyState = await maybeBufferBody(request);
  if (bodyState.kind === "too_large") {
    return textResponse(413, "Payload Too Large\n");
  }
  const bodyPreview = bodyState.kind === "buffered" ? bodyState.preview : "";

  const canaryDetected =
    (await detectValidCanary(config.canary.secret, path)) !== null ||
    (await detectValidCanary(config.canary.secret, query)) !== null ||
    (await scanCanaryInHeaders(config.canary.secret, request.headers)) ||
    (bodyPreview.length > 0 &&
      (await detectValidCanary(config.canary.secret, bodyPreview)) !== null);

  const emitOpts = {
    webhookUrl: config.alerts.webhookUrl,
    waitUntil: options.waitUntil,
    fetchFn: options.fetchFn,
    sleepFn,
    onEvent: options.onEvent,
  };

  if (allowlisted) {
    if (canaryDetected) {
      await store.incrementMetric("canaries_used");
      emitEvent(
        {
          ts: utcNowIso8601(nowMs),
          event: "canary_used",
          identity: identityKey,
          ip: ipForLog,
          score: 100,
          rules: ["canary_used", "allowlisted"],
          path,
          method,
        },
        { ...emitOpts, sendWebhook: true }
      );
    }
    return withCookie(
      await forwardToUpstream(
        request,
        bodyState,
        clientIp,
        config,
        store,
        options,
        nowMs
      )
    );
  }

  const windowMs = config.scoring.windowSecs * 1000;
  const loadBucket = async (key: string): Promise<IdentityRecord> => {
    const rec = (await store.getIdentity(key)) ?? createIdentityRecord(nowMs);
    pruneIdentityRecord(rec, nowMs, windowMs);
    return rec;
  };
  const ipBucketRecord = await loadBucket(ipBucket);
  const subnetBucketRecord = await loadBucket(subnetBucket);

  const existingRecord = await store.getIdentity(identityKey);
  let evalResult: EvalResult;
  let record: IdentityRecord;
  let ttlSecs: number;

  if (
    !canaryDetected &&
    config.mode === "enforce" &&
    (isBlocked(ipBucketRecord, nowMs) ||
      isTrapped(ipBucketRecord, nowMs) ||
      isTrapped(subnetBucketRecord, nowMs))
  ) {
    // Trap/block earned under a different UA/cookie from this IP/subnet.
    record = existingRecord ?? createIdentityRecord(nowMs);
    ttlSecs = config.scoring.trapTtlSecs;
    const blocked = isBlocked(ipBucketRecord, nowMs);
    evalResult = {
      action: blocked ? "blocked" : "trap",
      rawAction: blocked ? "blocked" : "trap",
      totalScore: Math.max(
        currentScore(ipBucketRecord),
        currentScore(subnetBucketRecord)
      ),
      triggeredRules: [
        blocked
          ? "shared_ip_blocked"
          : isTrapped(ipBucketRecord, nowMs)
            ? "shared_ip_trap"
            : "shared_subnet_trap",
      ],
      enteredTrapNow: false,
      alreadyTrapped: !blocked,
      strongPoints: 0,
    };
  } else {
    const evaluated = evaluateRequestOnRecord(
      config,
      existingRecord,
      {
        identityKey,
        method,
        path,
        query,
        userAgent,
        bodyPreview,
        canaryDetected,
        forceHoneypot,
      },
      nowMs
    );
    evalResult = evaluated.result;
    record = evaluated.record;
    ttlSecs = evaluated.ttlSecs;

    // Mirror strong signals into shared IP/subnet buckets.
    if (evalResult.strongPoints > 0) {
      const applyBucket = async (
        key: string,
        rec: IdentityRecord,
        weightPercent: number,
        rule: string
      ): Promise<boolean> => {
        const points = Math.floor(
          (evalResult.strongPoints * weightPercent) / 100
        );
        if (points <= 0) return false;
        rec.scoreEvents.push({ ruleId: rule, points, atMs: nowMs });
        rec.lastSeenMs = nowMs;
        if (config.mode === "enforce") {
          if (canaryDetected && rule === "shared_ip_signal") {
            rec.blockedUntilMs = nowMs + BLOCK_TTL_MS;
          } else if (
            currentScore(rec) >= config.scoring.trapThreshold &&
            !isTrapped(rec, nowMs)
          ) {
            rec.trappedUntilMs = nowMs + config.scoring.trapTtlSecs * 1000;
          }
        }
        try {
          await store.setIdentity(key, rec, Math.max(ttlSecs, 24 * 3600));
        } catch {
          // best-effort
        }
        return isTrapped(rec, nowMs) || isBlocked(rec, nowMs);
      };
      const ipTrapped = await applyBucket(
        ipBucket,
        ipBucketRecord,
        config.scoring.ipBucketWeightPercent,
        "shared_ip_signal"
      );
      const netTrapped = await applyBucket(
        subnetBucket,
        subnetBucketRecord,
        config.scoring.subnetBucketWeightPercent,
        "shared_subnet_signal"
      );
      if (
        config.mode === "enforce" &&
        (ipTrapped || netTrapped) &&
        (evalResult.action === "allow" || evalResult.action === "tarpit")
      ) {
        evalResult.action = "trap";
        evalResult.rawAction = "trap";
        evalResult.enteredTrapNow = true;
        evalResult.triggeredRules.push(
          ipTrapped ? "shared_ip_trap" : "shared_subnet_trap"
        );
      }
    }
  }

  let canaryTokenToServe = record.issuedCanary;
  let newlyIssuedCanary = false;

  if (evalResult.action === "trap" && !canaryTokenToServe) {
    canaryTokenToServe = await generateCanary(config.canary.secret, identityKey);
    record.issuedCanary = canaryTokenToServe;
    newlyIssuedCanary = true;
  }

  try {
    await store.setIdentity(identityKey, record, ttlSecs);
  } catch {
    // Best-effort state persistence; never break request handling on store outage
  }

  if (canaryDetected) {
    await store.incrementMetric("canaries_used");
    emitEvent(
      {
        ts: utcNowIso8601(nowMs),
        event: "canary_used",
        identity: identityKey,
        ip: ipForLog,
        score: evalResult.totalScore,
        rules: evalResult.triggeredRules,
        path,
        method,
      },
      { ...emitOpts, sendWebhook: true }
    );
  } else if (evalResult.triggeredRules.length > 0) {
    emitEvent(
      {
        ts: utcNowIso8601(nowMs),
        event: "scored",
        identity: identityKey,
        ip: ipForLog,
        score: evalResult.totalScore,
        rules: evalResult.triggeredRules,
        path,
        method,
      },
      { ...emitOpts, sendWebhook: false }
    );
  }

  switch (evalResult.action) {
    case "blocked": {
      await store.incrementMetric("blocked");
      emitEvent(
        {
          ts: utcNowIso8601(nowMs),
          event: "blocked",
          identity: identityKey,
          ip: ipForLog,
          score: evalResult.totalScore,
          rules: evalResult.triggeredRules,
          path,
          method,
        },
        { ...emitOpts, sendWebhook: false }
      );
      return withCookie(textResponse(403, "Forbidden\n"));
    }

    case "trap": {
      await store.incrementMetric("trapped");
      await store.incrementMetric("decoy_interactions");

      if (evalResult.enteredTrapNow) {
        emitEvent(
          {
            ts: utcNowIso8601(nowMs),
            event: "trap_entered",
            identity: identityKey,
            ip: ipForLog,
            score: evalResult.totalScore,
            rules: evalResult.triggeredRules,
            path,
            method,
          },
          { ...emitOpts, sendWebhook: false }
        );
      }

      if (newlyIssuedCanary) {
        await store.incrementMetric("canaries_issued");
        emitEvent(
          {
            ts: utcNowIso8601(nowMs),
            event: "canary_issued",
            identity: identityKey,
            ip: ipForLog,
            score: evalResult.totalScore,
            rules: ["canary_issued"],
            path,
            method,
          },
          { ...emitOpts, sendWebhook: false }
        );
      }

      emitEvent(
        {
          ts: utcNowIso8601(nowMs),
          event: "decoy_interaction",
          identity: identityKey,
          ip: ipForLog,
          score: evalResult.totalScore,
          rules: evalResult.triggeredRules,
          path,
          method,
        },
        { ...emitOpts, sendWebhook: false }
      );

      return withCookie(
        await serveDecoy(
        identityKey,
        path,
        query,
        request.headers,
          canaryTokenToServe ??
            (await generateCanary(config.canary.secret, identityKey))
        )
      );
    }

    case "tarpit": {
      await store.incrementMetric("tarpitted");
      emitEvent(
        {
          ts: utcNowIso8601(nowMs),
          event: "tarpit_applied",
          identity: identityKey,
          ip: ipForLog,
          score: evalResult.totalScore,
          rules: evalResult.triggeredRules,
          path,
          method,
        },
        { ...emitOpts, sendWebhook: false }
      );
      if (config.scoring.tarpitDelayMs > 0) {
        await sleepFn(config.scoring.tarpitDelayMs);
      }
      return withCookie(
        await forwardToUpstream(
          request,
          bodyState,
          clientIp,
          config,
          store,
          options,
          nowMs
        )
      );
    }

    case "allow":
    default:
      return withCookie(
        await forwardToUpstream(
          request,
          bodyState,
          clientIp,
          config,
          store,
          options,
          nowMs
        )
      );
  }
}
