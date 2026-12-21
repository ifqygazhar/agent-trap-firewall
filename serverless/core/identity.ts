import type { AllowlistConfig, Config } from "./types.js";

const encoder = new TextEncoder();

export function hexEncode(bytes: Uint8Array): string {
  let out = "";
  for (let i = 0; i < bytes.length; i += 1) {
    out += bytes[i]!.toString(16).padStart(2, "0");
  }
  return out;
}

export async function sha256(input: string): Promise<Uint8Array> {
  const buf = await crypto.subtle.digest("SHA-256", encoder.encode(input));
  return new Uint8Array(buf);
}

export async function hmacSha256(
  secret: string,
  message: string
): Promise<Uint8Array> {
  const key = await crypto.subtle.importKey(
    "raw",
    encoder.encode(secret),
    { name: "HMAC", hash: "SHA-256" },
    false,
    ["sign"]
  );
  const sig = await crypto.subtle.sign("HMAC", key, encoder.encode(message));
  return new Uint8Array(sig);
}

export function constantTimeEqual(a: string, b: string): boolean {
  const aBytes = encoder.encode(a);
  const bBytes = encoder.encode(b);
  if (aBytes.length !== bBytes.length) return false;
  let diff = 0;
  for (let i = 0; i < aBytes.length; i += 1) {
    diff |= aBytes[i]! ^ bBytes[i]!;
  }
  return diff === 0;
}

/**
 * Extracts client IP across Cloudflare Workers/Pages, Vercel Edge, and standard
 * reverse-proxy headers.
 */
export function extractClientIp(
  headers: Headers,
  trustForwardedFor: boolean
): string {
  // Cloudflare sets CF-Connecting-IP directly at the edge
  const cfIp = headers.get("cf-connecting-ip")?.trim();
  if (cfIp) return cfIp;

  // Vercel Edge sets x-vercel-forwarded-for or x-real-ip
  const vercelIp = headers.get("x-vercel-forwarded-for")?.split(",")[0]?.trim();
  if (vercelIp) return vercelIp;

  if (trustForwardedFor) {
    const xff = headers.get("x-forwarded-for")?.split(",")[0]?.trim();
    if (xff) return xff;

    const realIp = headers.get("x-real-ip")?.trim();
    if (realIp) return realIp;
  }

  return "0.0.0.0";
}

export function extractUserAgent(headers: Headers): string {
  return headers.get("user-agent") ?? "";
}

/**
 * Deterministic identity hash from (client_ip + user_agent), 32 lowercase hex chars.
 * Cryptographically identical to `src/identity.rs::compute_identity_key`.
 */
export async function computeIdentityKey(
  ip: string,
  userAgent: string
): Promise<string> {
  const digest = await sha256(`${ip}|${userAgent}`);
  return hexEncode(digest.subarray(0, 16));
}

/**
 * Deterministic 64-bit seed derived from an identity key (for decoy generation).
 */
export async function identitySeed(identityKey: string): Promise<bigint> {
  const digest = await sha256(identityKey);
  let seed = 0n;
  for (let i = 0; i < 8; i += 1) {
    seed |= BigInt(digest[i]!) << BigInt(i * 8);
  }
  return seed;
}

export async function formatIpForLog(ip: string, cfg: Config): Promise<string> {
  if (!cfg.hashIpsInLogs) {
    return ip;
  }
  try {
    const mac = await hmacSha256(cfg.canary.secret, ip);
    return hexEncode(mac.subarray(0, 8));
  } catch {
    return "redacted";
  }
}

function parseIpv4(ip: string): number | null {
  const parts = ip.split(".");
  if (parts.length !== 4) return null;
  let val = 0;
  for (const part of parts) {
    if (!/^\d+$/.test(part)) return null;
    const n = Number.parseInt(part, 10);
    if (n < 0 || n > 255) return null;
    val = (val * 256 + n) >>> 0;
  }
  return val;
}

function parseIpv6ToBigInt(ip: string): bigint | null {
  const clean = ip.toLowerCase();
  if (!clean.includes(":")) return null;
  const halves = clean.split("::");
  if (halves.length > 2) return null;

  const left = halves[0] ? halves[0].split(":").filter(Boolean) : [];
  const right = halves[1] ? halves[1].split(":").filter(Boolean) : [];
  const missing = 8 - (left.length + right.length);
  if (halves.length === 1 && missing !== 0) return null;
  if (halves.length === 2 && missing < 0) return null;

  const groups = [
    ...left,
    ...Array<string>(Math.max(0, missing)).fill("0"),
    ...right,
  ];
  if (groups.length !== 8) return null;

  let result = 0n;
  for (const g of groups) {
    if (!/^[0-9a-f]{1,4}$/.test(g)) return null;
    result = (result << 16n) | BigInt(Number.parseInt(g, 16));
  }
  return result;
}

export function ipMatchesCidr(ip: string, cidrOrIp: string): boolean {
  const trimmed = cidrOrIp.trim();
  if (!trimmed) return false;

  const [netStr, prefixStr] = trimmed.split("/");
  if (!netStr) return false;

  // Exact match shortcut
  if (prefixStr === undefined) {
    const a4 = parseIpv4(ip);
    const b4 = parseIpv4(netStr);
    if (a4 !== null && b4 !== null) return a4 === b4;
    const a6 = parseIpv6ToBigInt(ip);
    const b6 = parseIpv6ToBigInt(netStr);
    if (a6 !== null && b6 !== null) return a6 === b6;
    return ip === netStr;
  }

  const prefix = Number.parseInt(prefixStr, 10);
  if (!Number.isFinite(prefix) || prefix < 0) return false;

  const ip4 = parseIpv4(ip);
  const net4 = parseIpv4(netStr);
  if (ip4 !== null && net4 !== null) {
    if (prefix > 32) return false;
    if (prefix === 0) return true;
    const mask = (~0 << (32 - prefix)) >>> 0;
    return ((ip4 & mask) >>> 0) === ((net4 & mask) >>> 0);
  }

  const ip6 = parseIpv6ToBigInt(ip);
  const net6 = parseIpv6ToBigInt(netStr);
  if (ip6 !== null && net6 !== null) {
    if (prefix > 128) return false;
    if (prefix === 0) return true;
    const shift = BigInt(128 - prefix);
    return (ip6 >> shift) === (net6 >> shift);
  }

  return false;
}

export function isAllowlisted(
  ip: string,
  userAgent: string,
  allowlist: AllowlistConfig
): boolean {
  if (allowlist.ips.some((net) => ipMatchesCidr(ip, net))) {
    return true;
  }
  if (userAgent) {
    const uaLower = userAgent.toLowerCase();
    if (
      allowlist.userAgents
        .filter((s) => s.length > 0)
        .some((sub) => uaLower.includes(sub.toLowerCase()))
    ) {
      return true;
    }
  }
  return false;
}

/** Bucket key shared by every visitor from the same IP (see Rust identity.rs). */
export async function ipBucketKey(ip: string): Promise<string> {
  const digest = await sha256(`ip|${ip}`);
  return `ip:${hexEncode(digest.subarray(0, 16))}`;
}

/** Bucket key shared by a whole subnet (/24 IPv4, /64 IPv6). */
export async function subnetBucketKey(ip: string): Promise<string> {
  let network = ip;
  const v4 = parseIpv4(ip);
  if (v4 !== null) {
    const o = ip.split(".");
    network = `${o[0]}.${o[1]}.${o[2]}.0/24`;
  } else {
    const v6 = parseIpv6ToBigInt(ip);
    if (v6 !== null) {
      const groups: string[] = [];
      for (let i = 3; i >= 0; i -= 1) {
        groups.push(((v6 >> BigInt(16 * (i + 4))) & 0xffffn).toString(16));
      }
      network = `${groups.join(":")}::/64`;
    }
  }
  const digest = await sha256(`net|${network}`);
  return `net:${hexEncode(digest.subarray(0, 16))}`;
}

export const STICKY_COOKIE_NAME = "__atf_id";

async function cookieSignature(secret: string, id: string): Promise<string> {
  const mac = await hmacSha256(secret, `cookie:${id}`);
  return hexEncode(mac.subarray(0, 8));
}

export async function issueStickyCookie(secret: string): Promise<string> {
  const bytes = new Uint8Array(16);
  crypto.getRandomValues(bytes);
  const id = hexEncode(bytes);
  return `${id}.${await cookieSignature(secret, id)}`;
}

export async function stickyCookieIdentityKey(
  secret: string,
  value: string
): Promise<string | null> {
  const dot = value.indexOf(".");
  if (dot < 0) return null;
  const id = value.slice(0, dot);
  const sig = value.slice(dot + 1);
  if (!/^[0-9a-f]{32}$/.test(id)) return null;
  const expected = await cookieSignature(secret, id);
  if (!constantTimeEqual(expected, sig)) return null;
  const digest = await sha256(`cookie|${id}`);
  return `ck:${hexEncode(digest.subarray(0, 16))}`;
}

export function extractStickyCookie(headers: Headers): string | null {
  const raw = headers.get("cookie");
  if (!raw) return null;
  for (const part of raw.split(";")) {
    const eq = part.indexOf("=");
    if (eq > 0 && part.slice(0, eq).trim() === STICKY_COOKIE_NAME) {
      return part.slice(eq + 1).trim();
    }
  }
  return null;
}
