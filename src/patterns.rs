use aho_corasick::{AhoCorasick, AhoCorasickBuilder};

pub const PAYLOAD_PATTERNS: &[&str] = &[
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

pub const SCANNER_USER_AGENTS: &[&str] = &[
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

pub const SENSITIVE_PATH_PREFIXES: &[&str] = &[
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

pub const LOGIN_PATH_MARKERS: &[&str] = &[
    "/login",
    "/signin",
    "/auth/login",
    "/api/login",
    "/api/auth",
    "/wp-login",
    "/session",
];

pub struct PatternMatcher {
    payload_ac: AhoCorasick,
    scanner_ac: AhoCorasick,
}

impl PatternMatcher {
    pub fn new() -> Result<Self, aho_corasick::BuildError> {
        let payload_ac = AhoCorasickBuilder::new()
            .ascii_case_insensitive(true)
            .build(PAYLOAD_PATTERNS)?;
        let scanner_ac = AhoCorasickBuilder::new()
            .ascii_case_insensitive(true)
            .build(SCANNER_USER_AGENTS)?;
        Ok(Self {
            payload_ac,
            scanner_ac,
        })
    }

    /// Counts distinct payload pattern matches in the given decoded lowercase text.
    pub fn count_distinct_payload_matches(&self, text: &str) -> usize {
        let mut seen = [false; PAYLOAD_PATTERNS.len()];
        for mat in self.payload_ac.find_iter(text) {
            let idx = mat.pattern().as_usize();
            if idx < seen.len() {
                seen[idx] = true;
            }
        }
        seen.iter().filter(|&&b| b).count()
    }

    pub fn is_scanner_user_agent(&self, user_agent: &str) -> bool {
        !user_agent.is_empty() && self.scanner_ac.is_match(user_agent)
    }
}

/// Decodes percent-encoding once (and '+' as space when `plus_as_space` is true).
pub fn url_decode_once(input: &str, plus_as_space: bool) -> String {
    let bytes = input.as_bytes();
    let mut out = Vec::with_capacity(bytes.len());
    let mut i = 0;
    while i < bytes.len() {
        if bytes[i] == b'%' && i + 2 < bytes.len() {
            if let (Some(h), Some(l)) = (hex_val(bytes[i + 1]), hex_val(bytes[i + 2])) {
                out.push((h << 4) | l);
                i += 3;
                continue;
            }
        } else if plus_as_space && bytes[i] == b'+' {
            out.push(b' ');
            i += 1;
            continue;
        }
        out.push(bytes[i]);
        i += 1;
    }
    String::from_utf8_lossy(&out).into_owned()
}

fn hex_val(b: u8) -> Option<u8> {
    match b {
        b'0'..=b'9' => Some(b - b'0'),
        b'a'..=b'f' => Some(b - b'a' + 10),
        b'A'..=b'F' => Some(b - b'A' + 10),
        _ => None,
    }
}

pub fn has_path_traversal(decoded_path_and_query: &str) -> bool {
    let lower = decoded_path_and_query.to_ascii_lowercase();
    lower.contains("../") || lower.contains("..\\")
}

pub fn is_sensitive_path(path: &str) -> bool {
    let lower = path.to_ascii_lowercase();
    SENSITIVE_PATH_PREFIXES
        .iter()
        .any(|prefix| lower.starts_with(prefix))
}

pub fn is_login_path(path: &str) -> bool {
    let lower = path.to_ascii_lowercase();
    LOGIN_PATH_MARKERS
        .iter()
        .any(|marker| lower.contains(marker))
}
