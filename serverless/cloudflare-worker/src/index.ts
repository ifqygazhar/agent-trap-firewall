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

export interface WorkerEnv extends EnvRecord {
  AGENT_TRAP_KV?: KVNamespaceLike;
  UPSTASH_REDIS_REST_URL?: string;
  UPSTASH_REDIS_REST_TOKEN?: string;
}

export interface ExecutionContextLike {
  waitUntil(promise: Promise<unknown>): void;
}

// Per-isolate fallback when neither Cloudflare KV nor Upstash Redis is configured.
const fallbackMemoryStore = new MemoryStateStore();

function resolveStore(env: WorkerEnv): StateStore {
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

export default {
  async fetch(
    request: Request,
    env: WorkerEnv,
    ctx: ExecutionContextLike
  ): Promise<Response> {
    const config = configFromEnv(env);
    const store = resolveStore(env);
    return handleRequest(request, config, store, {
      waitUntil: (p) => ctx.waitUntil(p),
    });
  },
};
