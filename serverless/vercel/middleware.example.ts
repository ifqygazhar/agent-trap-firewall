import {
  MemoryStateStore,
  UpstashRedisStateStore,
  configFromEnv,
  handleRequest,
  type EnvRecord,
  type StateStore,
} from "../core/index.js";

interface EdgeEvent {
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
 * Drop-in Vercel / Next.js Edge Middleware.
 *
 * Copy this file to your project root as `middleware.ts` and adjust the import
 * path to `serverless/core/index.js`. Clean requests receive the standard
 * `x-middleware-next: 1` header so Vercel routes them directly to your app
 * without an external reverse proxy.
 */
export default async function middleware(
  request: Request,
  event?: EdgeEvent
): Promise<Response> {
  const env = getEnv();
  const appConfig = configFromEnv(env);
  const store = resolveStore(env);

  return handleRequest(request, appConfig, store, {
    waitUntil: event?.waitUntil ? (p) => event.waitUntil?.(p) : undefined,
    forwardRequest: async () =>
      new Response(null, {
        headers: { "x-middleware-next": "1" },
      }),
  });
}

export const config = {
  matcher: ["/((?!_next/static|_next/image|favicon.ico).*)"],
};
