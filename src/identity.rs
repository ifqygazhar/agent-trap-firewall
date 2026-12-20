use crate::config::{AllowlistConfig, Config};
use axum::http::HeaderMap;
use hmac::{Hmac, Mac};
use sha2::{Digest, Sha256};
use std::net::IpAddr;

type HmacSha256 = Hmac<Sha256>;

pub fn hex_encode(bytes: &[u8]) -> String {
    const HEX: &[u8; 16] = b"0123456789abcdef";
    let mut out = String::with_capacity(bytes.len() * 2);
    for &b in bytes {
        out.push(HEX[(b >> 4) as usize] as char);
        out.push(HEX[(b & 0x0f) as usize] as char);
    }
    out
}

pub fn extract_client_ip(peer_ip: IpAddr, headers: &HeaderMap, trust_xff: bool) -> IpAddr {
    if trust_xff {
        if let Some(xff) = headers.get("x-forwarded-for").and_then(|v| v.to_str().ok()) {
            if let Some(first) = xff.split(',').next() {
                if let Ok(parsed) = first.trim().parse::<IpAddr>() {
                    return parsed;
                }
            }
        }
    }
    peer_ip
}

pub fn extract_user_agent(headers: &HeaderMap) -> &str {
    headers
        .get(axum::http::header::USER_AGENT)
        .and_then(|v| v.to_str().ok())
        .unwrap_or("")
}

/// Deterministic identity hash from (client_ip + user_agent), 32 lowercase hex chars.
pub fn compute_identity_key(ip: IpAddr, user_agent: &str) -> String {
    let mut hasher = Sha256::new();
    hasher.update(ip.to_string().as_bytes());
    hasher.update(b"|");
    hasher.update(user_agent.as_bytes());
    let digest = hasher.finalize();
    hex_encode(&digest[..16])
}

/// Returns a deterministic 64-bit seed derived from an identity key (for decoy generation).
pub fn identity_seed(identity_key: &str) -> u64 {
    let mut hasher = Sha256::new();
    hasher.update(identity_key.as_bytes());
    let digest = hasher.finalize();
    let mut buf = [0u8; 8];
    buf.copy_from_slice(&digest[..8]);
    u64::from_le_bytes(buf)
}

pub fn format_ip_for_log(ip: IpAddr, cfg: &Config) -> String {
    if !cfg.hash_ips_in_logs {
        return ip.to_string();
    }
    match HmacSha256::new_from_slice(cfg.canary.secret.as_bytes()) {
        Ok(mut mac) => {
            mac.update(ip.to_string().as_bytes());
            let res = mac.finalize().into_bytes();
            hex_encode(&res[..8])
        }
        Err(_) => "redacted".to_string(),
    }
}

pub fn is_allowlisted(ip: IpAddr, user_agent: &str, allowlist: &AllowlistConfig) -> bool {
    if allowlist.ips.iter().any(|net| net.contains(&ip)) {
        return true;
    }
    if !user_agent.is_empty() {
        let ua_lower = user_agent.to_ascii_lowercase();
        if allowlist
            .user_agents
            .iter()
            .filter(|s| !s.is_empty())
            .any(|sub| ua_lower.contains(&sub.to_ascii_lowercase()))
        {
            return true;
        }
    }
    false
}
