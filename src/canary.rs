use crate::identity::hex_encode;
use hmac::{Hmac, Mac};
use sha2::{Digest, Sha256};

type HmacSha256 = Hmac<Sha256>;

pub const CANARY_PREFIX: &str = "atf_canary_";

fn sign_id(secret: &str, id: &str) -> String {
    let mut mac = match HmacSha256::new_from_slice(secret.as_bytes()) {
        Ok(m) => m,
        Err(_) => return String::new(),
    };
    mac.update(id.as_bytes());
    let result = mac.finalize().into_bytes();
    // 8 bytes = 16 lowercase hex chars
    hex_encode(&result[..8])
}

/// Deterministic canary ID per trapped identity so we can attribute leaks.
pub fn canary_id_for_identity(identity_key: &str) -> String {
    let mut hasher = Sha256::new();
    hasher.update(b"canary-id:");
    hasher.update(identity_key.as_bytes());
    let digest = hasher.finalize();
    hex_encode(&digest[..6]) // 12 hex chars
}

pub fn generate_canary(secret: &str, identity_key: &str) -> String {
    let id = canary_id_for_identity(identity_key);
    let sig = sign_id(secret, &id);
    format!("{CANARY_PREFIX}{id}_{sig}")
}

fn constant_time_eq(a: &[u8], b: &[u8]) -> bool {
    if a.len() != b.len() {
        return false;
    }
    let mut diff = 0u8;
    for (&x, &y) in a.iter().zip(b.iter()) {
        diff |= x ^ y;
    }
    diff == 0
}

pub fn verify_canary(secret: &str, token: &str) -> Option<String> {
    let rest = token.strip_prefix(CANARY_PREFIX)?;
    let (id, sig) = rest.split_once('_')?;
    if id.is_empty() || sig.len() != 16 {
        return None;
    }
    let expected = sign_id(secret, id);
    if constant_time_eq(sig.as_bytes(), expected.as_bytes()) {
        Some(id.to_string())
    } else {
        None
    }
}

/// Scans arbitrary text for any valid `atf_canary_<id>_<sig>` token.
pub fn detect_valid_canary(secret: &str, text: &str) -> Option<String> {
    let mut search_start = 0;
    while let Some(rel) = text[search_start..].find(CANARY_PREFIX) {
        let idx = search_start + rel;
        let slice = &text[idx..];
        let token_len = slice
            .bytes()
            .take_while(|b| b.is_ascii_alphanumeric() || *b == b'_')
            .count();
        let candidate = &slice[..token_len];
        if let Some(id) = verify_canary(secret, candidate) {
            return Some(id);
        }
        search_start = idx + CANARY_PREFIX.len();
    }
    None
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn generates_and_verifies_canary() {
        let secret = "super-secret-key";
        let token = generate_canary(secret, "ident-123");
        assert!(token.starts_with(CANARY_PREFIX));
        assert!(verify_canary(secret, &token).is_some());
        assert!(verify_canary("wrong-secret", &token).is_none());

        let embedded = format!("Authorization: Bearer {token} extra");
        assert!(detect_valid_canary(secret, &embedded).is_some());
    }
}
