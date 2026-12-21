export const PAYLOAD_PATTERNS: readonly string[] = [
  "union select",
  "or 1=1",
  "' or '",
  "<script",
  "onerror=",
  "../",
  "/etc/passwd",
  "sleep(",
  "benchmark(",
  "${",
  "{{7*7}}",
  "169.254.169.254",
  "metadata.google",
];

export const SCANNER_USER_AGENTS: readonly string[] = [
  "sqlmap",
  "nikto",
  "nmap",
  "zgrab",
  "masscan",
  "nuclei",
  "ffuf",
  "gobuster",
  "dirbuster",
  "wpscan",
  "burpsuite",
  "acunetix",
  "nessus",
];

export const SENSITIVE_PATH_PREFIXES: readonly string[] = [
  "/admin",
  "/login",
  "/signin",
  "/auth",
  "/api/users",
  "/api/admin",
  "/api/keys",
  "/api/config",
  "/config",
  "/internal",
  "/graphql",
  "/swagger",
  "/actuator",
  "/wp-login",
  "/backup",
];

export const LOGIN_PATH_MARKERS: readonly string[] = [
  "/login",
  "/signin",
  "/auth/login",
  "/api/login",
  "/api/auth",
  "/wp-login",
  "/session",
];

export function countDistinctPayloadMatches(text: string): number {
  const lower = text.toLowerCase();
  let count = 0;
  for (const pattern of PAYLOAD_PATTERNS) {
    if (lower.includes(pattern)) {
      count += 1;
    }
  }
  return count;
}

export function isScannerUserAgent(userAgent: string): boolean {
  if (!userAgent) return false;
  const lower = userAgent.toLowerCase();
  return SCANNER_USER_AGENTS.some((ua) => lower.includes(ua));
}

function hexVal(code: number): number {
  if (code >= 48 && code <= 57) return code - 48; // 0-9
  if (code >= 97 && code <= 102) return code - 97 + 10; // a-f
  if (code >= 65 && code <= 70) return code - 65 + 10; // A-F
  return -1;
}

/**
 * Decodes percent-encoding once (and '+' as space when `plusAsSpace` is true),
 * matching `src/patterns.rs::url_decode_once` without throwing on malformed escapes.
 */
export function urlDecodeOnce(input: string, plusAsSpace: boolean): string {
  const encoder = new TextEncoder();
  const bytes = encoder.encode(input);
  const out: number[] = [];
  let i = 0;
  while (i < bytes.length) {
    const b = bytes[i]!;
    if (b === 0x25 && i + 2 < bytes.length) {
      const h = hexVal(bytes[i + 1]!);
      const l = hexVal(bytes[i + 2]!);
      if (h >= 0 && l >= 0) {
        out.push((h << 4) | l);
        i += 3;
        continue;
      }
    } else if (plusAsSpace && b === 0x2b) {
      out.push(0x20);
      i += 1;
      continue;
    }
    out.push(b);
    i += 1;
  }
  return new TextDecoder("utf-8", { fatal: false }).decode(new Uint8Array(out));
}

export function hasPathTraversal(decodedPathAndQuery: string): boolean {
  const lower = decodedPathAndQuery.toLowerCase();
  return lower.includes("../") || lower.includes("..\\");
}

export function isSensitivePath(path: string): boolean {
  const lower = path.toLowerCase();
  return SENSITIVE_PATH_PREFIXES.some((prefix) => lower.startsWith(prefix));
}

export function isLoginPath(path: string): boolean {
  const lower = path.toLowerCase();
  return LOGIN_PATH_MARKERS.some((marker) => lower.includes(marker));
}
