import { constantTimeEqual, hexEncode, hmacSha256, sha256 } from "./identity.js";

export const CANARY_PREFIX = "atf_canary_";

async function signId(secret: string, id: string): Promise<string> {
  const mac = await hmacSha256(secret, id);
  // 8 bytes = 16 lowercase hex chars (matches src/canary.rs)
  return hexEncode(mac.subarray(0, 8));
}

/**
 * Deterministic canary ID per trapped identity so we can attribute leaks.
 * Matches `src/canary.rs::canary_id_for_identity`.
 */
export async function canaryIdForIdentity(identityKey: string): Promise<string> {
  const digest = await sha256(`canary-id:${identityKey}`);
  return hexEncode(digest.subarray(0, 6)); // 12 hex chars
}

/**
 * Generates an HMAC-SHA256-signed canary token compatible with the Rust binary.
 */
export async function generateCanary(
  secret: string,
  identityKey: string
): Promise<string> {
  const id = await canaryIdForIdentity(identityKey);
  const sig = await signId(secret, id);
  return `${CANARY_PREFIX}${id}_${sig}`;
}

export async function verifyCanary(
  secret: string,
  token: string
): Promise<string | null> {
  if (!token.startsWith(CANARY_PREFIX)) return null;
  const rest = token.slice(CANARY_PREFIX.length);
  const sep = rest.indexOf("_");
  if (sep <= 0) return null;
  const id = rest.slice(0, sep);
  const sig = rest.slice(sep + 1);
  if (!id || sig.length !== 16) return null;

  const expected = await signId(secret, id);
  return constantTimeEqual(sig, expected) ? id : null;
}

/**
 * Scans arbitrary text for any valid `atf_canary_<id>_<sig>` token.
 */
export async function detectValidCanary(
  secret: string,
  text: string
): Promise<string | null> {
  let searchStart = 0;
  while (searchStart < text.length) {
    const idx = text.indexOf(CANARY_PREFIX, searchStart);
    if (idx === -1) return null;

    let end = idx;
    while (end < text.length) {
      const code = text.charCodeAt(end);
      const isAlphaNumOrUnderscore =
        (code >= 48 && code <= 57) ||
        (code >= 65 && code <= 90) ||
        (code >= 97 && code <= 122) ||
        code === 95;
      if (!isAlphaNumOrUnderscore) break;
      end += 1;
    }

    const candidate = text.slice(idx, end);
    const verified = await verifyCanary(secret, candidate);
    if (verified !== null) {
      return verified;
    }

    searchStart = idx + CANARY_PREFIX.length;
  }
  return null;
}
