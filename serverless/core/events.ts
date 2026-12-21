import type { SecurityEvent } from "./types.js";

export function utcNowIso8601(nowMs = Date.now()): string {
  return new Date(nowMs).toISOString().replace(/\.\d{3}Z$/, "Z");
}

export async function sendWebhookWithRetry(
  url: string,
  payload: string,
  fetchFn: typeof fetch = fetch,
  sleepFn: (ms: number) => Promise<void> = (ms) =>
    new Promise((resolve) => setTimeout(resolve, ms))
): Promise<void> {
  const backoffs = [200, 800];
  for (let attempt = 0; attempt <= backoffs.length; attempt += 1) {
    try {
      const controller = new AbortController();
      const timer = setTimeout(() => controller.abort(), 5000);
      try {
        const res = await fetchFn(url, {
          method: "POST",
          headers: { "content-type": "application/json" },
          body: payload,
          signal: controller.signal,
        });
        if (res.ok) return;
      } finally {
        clearTimeout(timer);
      }
    } catch {
      // Retry on transient error or timeout
    }

    if (attempt < backoffs.length) {
      await sleepFn(backoffs[attempt]!);
    }
  }
}

export function emitEvent(
  event: SecurityEvent,
  opts: {
    sendWebhook: boolean;
    webhookUrl: string;
    waitUntil?: (p: Promise<unknown>) => void;
    fetchFn?: typeof fetch;
    sleepFn?: (ms: number) => Promise<void>;
    onEvent?: (event: SecurityEvent) => void;
  }
): void {
  if (opts.onEvent) {
    opts.onEvent(event);
  } else {
    console.log(JSON.stringify(event));
  }

  if (opts.sendWebhook && opts.webhookUrl) {
    const task = sendWebhookWithRetry(
      opts.webhookUrl,
      JSON.stringify(event),
      opts.fetchFn ?? fetch,
      opts.sleepFn
    ).catch(() => {});

    if (opts.waitUntil) {
      opts.waitUntil(task);
    }
  }
}
