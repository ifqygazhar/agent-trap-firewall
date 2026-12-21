import {
  MemoryStateStore,
  UpstashRedisStateStore,
  configFromEnv,
  handleRequest,
  type EnvRecord,
  type StateStore,
} from "../../core/index.js";

export const config = {
  runtime: "edge",
};

interface VercelRequestContext {
  waitUntil?: (promise: Promise<unknown>) => void;
}

const fallbackMemoryStore = new MemoryStateStore();

function getEnv(): EnvRecord {
  const proc = (globalThis as { process?: { env?: EnvRecord } }).process;
  return proc?.env ?? {};
}

function resolveStore(env: EnvRecord): StateStore {
  const redisUrl = env.UPSTASH_REDIS_REST_URL ?? env.KV_REST_API_URL;
  const redisToken = env.UPSTASH_REDIS_REST_TOKEN ?? env.KV_REST_API_TOKEN;
  if (
    typeof redisUrl === "string" &&
    redisUrl.length > 0 &&
    typeof redisToken === "string" &&
    redisToken.length > 0
  ) {
    return new UpstashRedisStateStore({ url: redisUrl, token: redisToken });
  }
  return fallbackMemoryStore;
}

/**
 * Standalone Vercel Edge Function reverse proxy.
 * Deploy `serverless/vercel` (with `vercel.json` rewriting all paths here)
 * and set `AGENT_TRAP_UPSTREAM` in your Vercel project environment variables.
 */
export default async function handler(
  request: Request,
  context?: VercelRequestContext
): Promise<Response> {
  const env = getEnv();
  const appConfig = configFromEnv(env);
  const store = resolveStore(env);

  return handleRequest(request, appConfig, store, {
    waitUntil: context?.waitUntil
      ? (p) => context.waitUntil?.(p)
      : undefined,
  });
}
