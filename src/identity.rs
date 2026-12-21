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

/// Bucket key shared by every visitor from the same IP, regardless of
/// User-Agent or cookie. Strong signals (honeypot, payload, traversal,
/// canary) are mirrored here so rotating the User-Agent cannot reset them.
pub fn ip_bucket_key(ip: IpAddr) -> String {
    let mut hasher = Sha256::new();
    hasher.update(b"ip|");
    hasher.update(ip.to_string().as_bytes());
    format!("ip:{}", hex_encode(&hasher.finalize()[..16]))
}

/// Bucket key shared by a whole subnet (/24 IPv4, /64 IPv6). Receives a
/// reduced share of strong signals so rotating IPs inside one cloud/VPN
/// range still accumulates, without one visitor instantly trapping a
/// whole NAT/CGNAT range.
pub fn subnet_bucket_key(ip: IpAddr) -> String {
    let network = match ip {
        IpAddr::V4(v4) => {
            let o = v4.octets();
            format!("{}.{}.{}.0/24", o[0], o[1], o[2])
        }
        IpAddr::V6(v6) => {
            let s = v6.segments();
            format!("{:x}:{:x}:{:x}:{:x}::/64", s[0], s[1], s[2], s[3])
        }
    };
    let mut hasher = Sha256::new();
    hasher.update(b"net|");
    hasher.update(network.as_bytes());
    format!("net:{}", hex_encode(&hasher.finalize()[..16]))
}

pub const STICKY_COOKIE_NAME: &str = "__atf_id";

fn cookie_signature(secret: &str, id: &str) -> String {
    match HmacSha256::new_from_slice(secret.as_bytes()) {
        Ok(mut mac) => {
            mac.update(b"cookie:");
            mac.update(id.as_bytes());
            hex_encode(&mac.finalize().into_bytes()[..8])
        }
        Err(_) => String::new(),
    }
}

/// Issues a fresh sticky-cookie value `<id>.<sig>`; the id is random and
/// the signature prevents visitors from forging or choosing identities.
pub fn issue_sticky_cookie(secret: &str) -> String {
    let id = format!("{:016x}{:016x}", fastrand::u64(..), fastrand::u64(..));
    format!("{id}.{}", cookie_signature(secret, &id))
}

/// Validates a sticky-cookie value and returns its identity key. The same
/// cookie keeps the same identity across IP and User-Agent changes.
pub fn sticky_cookie_identity_key(secret: &str, value: &str) -> Option<String> {
    let (id, sig) = value.split_once('.')?;
    if id.len() != 32 || !id.bytes().all(|b| b.is_ascii_hexdigit()) {
        return None;
    }
    let expected = cookie_signature(secret, id);
    if expected.len() != sig.len() {
        return None;
    }
    let mut diff = 0u8;
    for (a, b) in expected.bytes().zip(sig.bytes()) {
        diff |= a ^ b;
    }
    if diff != 0 {
        return None;
    }
    let mut hasher = Sha256::new();
    hasher.update(b"cookie|");
    hasher.update(id.as_bytes());
    Some(format!("ck:{}", hex_encode(&hasher.finalize()[..16])))
}

pub fn extract_sticky_cookie(headers: &HeaderMap) -> Option<String> {
    let raw = headers.get(axum::http::header::COOKIE)?.to_str().ok()?;
    for part in raw.split(';') {
        if let Some((name, value)) = part.trim().split_once('=') {
            if name == STICKY_COOKIE_NAME {
                return Some(value.trim().to_string());
            }
        }
    }
    None
}
