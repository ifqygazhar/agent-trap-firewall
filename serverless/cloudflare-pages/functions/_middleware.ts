import {
  CloudflareKVStateStore,
  MemoryStateStore,
  UpstashRedisStateStore,
  configFromEnv,
  handleRequest,
  type EnvRecord,
  type KVNamespaceLike,
  type StateStore,
} from "../../core/index.js";

export interface PagesEnv extends EnvRecord {
  AGENT_TRAP_KV?: KVNamespaceLike;
  UPSTASH_REDIS_REST_URL?: string;
  UPSTASH_REDIS_REST_TOKEN?: string;
}

export interface PagesFunctionContext {
  request: Request;
  env: PagesEnv;
  next: (input?: Request | string) => Promise<Response>;
  waitUntil: (promise: Promise<unknown>) => void;
}

const fallbackMemoryStore = new MemoryStateStore();

function resolveStore(env: PagesEnv): StateStore {
  if (env.AGENT_TRAP_KV) {
    return new CloudflareKVStateStore(env.AGENT_TRAP_KV);
  }
  if (env.UPSTASH_REDIS_REST_URL && env.UPSTASH_REDIS_REST_TOKEN) {
    return new UpstashRedisStateStore({
      url: env.UPSTASH_REDIS_REST_URL,
      token: env.UPSTASH_REDIS_REST_TOKEN,
    });
  }
  return fallbackMemoryStore;
}

/**
 * Cloudflare Pages Middleware.
 *
 * - If `AGENT_TRAP_UPSTREAM` is empty (default for protecting a Cloudflare Pages
 *   site directly), clean requests are handed off to `context.next()`.
 * - If `AGENT_TRAP_UPSTREAM` is set, clean requests are reverse-proxied to that
 *   upstream origin.
 */
export async function onRequest(
  context: PagesFunctionContext
): Promise<Response> {
  const config = configFromEnv(context.env);
  const store = resolveStore(context.env);

  return handleRequest(context.request, config, store, {
    waitUntil: (p) => context.waitUntil(p),
    forwardRequest: config.upstream
      ? undefined
      : (req) => context.next(req),
  });
}
