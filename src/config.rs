use ipnet::IpNet;
use serde::Deserialize;
use std::net::SocketAddr;
use std::path::Path;
use thiserror::Error;

#[derive(Debug, Error)]
pub enum ConfigError {
    #[error("failed to read config file '{path}': {source}")]
    Io {
        path: String,
        #[source]
        source: std::io::Error,
    },
    #[error("failed to parse TOML config: {0}")]
    Parse(#[from] toml::de::Error),
    #[error("invalid configuration: {0}")]
    Validation(String),
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Deserialize, Default)]
#[serde(rename_all = "lowercase")]
pub enum Mode {
    #[default]
    Monitor,
    Enforce,
}

#[derive(Debug, Clone, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct Config {
    pub listen: String,
    pub upstream: String,
    pub mode: Mode,
    pub trust_forwarded_for: bool,
    pub hash_ips_in_logs: bool,
    pub upstream_connect_timeout_secs: u64,
    pub upstream_request_timeout_secs: u64,
    pub scoring: ScoringConfig,
    pub allowlist: AllowlistConfig,
    pub honeypot: HoneypotConfig,
    pub canary: CanaryConfig,
    pub alerts: AlertsConfig,
    pub admin: AdminConfig,
}

impl Default for Config {
    fn default() -> Self {
        Self {
            listen: "0.0.0.0:8080".to_string(),
            upstream: "http://127.0.0.1:3000".to_string(),
            mode: Mode::Monitor,
            trust_forwarded_for: false,
            hash_ips_in_logs: false,
            upstream_connect_timeout_secs: 5,
            upstream_request_timeout_secs: 30,
            scoring: ScoringConfig::default(),
            allowlist: AllowlistConfig::default(),
            honeypot: HoneypotConfig::default(),
            canary: CanaryConfig::default(),
            alerts: AlertsConfig::default(),
            admin: AdminConfig::default(),
        }
    }
}

#[derive(Debug, Clone, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct ScoringConfig {
    pub window_secs: u64,
    pub tarpit_threshold: u32,
    pub trap_threshold: u32,
    pub trap_ttl_secs: u64,
    pub tarpit_delay_ms: u64,
    /// Share (percent) of strong-signal points mirrored into the per-IP
    /// bucket, so User-Agent rotation cannot reset them. 0 disables.
    pub ip_bucket_weight_percent: u32,
    /// Share (percent) mirrored into the per-subnet bucket (/24, /64).
    pub subnet_bucket_weight_percent: u32,
    /// Issue a signed sticky cookie so identity survives IP/UA changes.
    pub sticky_cookie: bool,
}

impl Default for ScoringConfig {
    fn default() -> Self {
        Self {
            window_secs: 600,
            tarpit_threshold: 30,
            trap_threshold: 60,
            trap_ttl_secs: 1800,
            tarpit_delay_ms: 3000,
            ip_bucket_weight_percent: 100,
            subnet_bucket_weight_percent: 50,
            sticky_cookie: true,
        }
    }
}

#[derive(Debug, Clone, Deserialize, Default)]
#[serde(default, deny_unknown_fields)]
pub struct AllowlistConfig {
    pub ips: Vec<IpNet>,
    pub user_agents: Vec<String>,
}

#[derive(Debug, Clone, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct HoneypotConfig {
    pub paths: Vec<String>,
}

impl Default for HoneypotConfig {
    fn default() -> Self {
        Self {
            paths: vec![
                "/.env".to_string(),
                "/.git/config".to_string(),
                "/wp-admin".to_string(),
                "/admin-backup".to_string(),
                "/debug".to_string(),
                "/phpinfo.php".to_string(),
                "/.aws/credentials".to_string(),
            ],
        }
    }
}

#[derive(Debug, Clone, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct CanaryConfig {
    pub secret: String,
}

impl Default for CanaryConfig {
    fn default() -> Self {
        Self {
            secret: "change-me-in-production".to_string(),
        }
    }
}

#[derive(Debug, Clone, Deserialize, Default)]
#[serde(default, deny_unknown_fields)]
pub struct AlertsConfig {
    pub webhook_url: String,
    pub event_log: String,
}

#[derive(Debug, Clone, Deserialize, Default)]
#[serde(default, deny_unknown_fields)]
pub struct AdminConfig {
    pub token: String,
}

impl Config {
    pub fn from_file(path: &Path) -> Result<Self, ConfigError> {
        let raw = std::fs::read_to_string(path).map_err(|source| ConfigError::Io {
            path: path.display().to_string(),
            source,
        })?;
        Self::from_toml_str(&raw)
    }

    pub fn from_toml_str(raw: &str) -> Result<Self, ConfigError> {
        let mut cfg: Config = toml::from_str(raw)?;
        cfg.apply_env_overrides();
        cfg.validate()?;
        Ok(cfg)
    }

    pub fn apply_env_overrides(&mut self) {
        if let Ok(secret) = std::env::var("AGENT_TRAP_CANARY_SECRET") {
            if !secret.is_empty() {
                self.canary.secret = secret;
            }
        }
        if let Ok(token) = std::env::var("AGENT_TRAP_ADMIN_TOKEN") {
            if !token.is_empty() {
                self.admin.token = token;
            }
        }
    }

    pub fn validate(&self) -> Result<(), ConfigError> {
        self.listen.parse::<SocketAddr>().map_err(|e| {
            ConfigError::Validation(format!("invalid listen address '{}': {e}", self.listen))
        })?;

        let uri: hyper::Uri = self.upstream.parse().map_err(|e| {
            ConfigError::Validation(format!("invalid upstream URL '{}': {e}", self.upstream))
        })?;
        match uri.scheme_str() {
            Some("http") | Some("https") => {}
            Some(other) => {
                return Err(ConfigError::Validation(format!(
                    "unsupported upstream scheme '{other}' (supports http:// and https://)"
                )));
            }
            None => {
                return Err(ConfigError::Validation(
                    "upstream URL must include scheme (e.g. http://127.0.0.1:3000)".to_string(),
                ));
            }
        }
        if uri.authority().is_none() {
            return Err(ConfigError::Validation(
                "upstream URL must include host".to_string(),
            ));
        }

        if self.scoring.window_secs == 0 {
            return Err(ConfigError::Validation(
                "scoring.window_secs must be > 0".to_string(),
            ));
        }
        if self.scoring.tarpit_threshold == 0 {
            return Err(ConfigError::Validation(
                "scoring.tarpit_threshold must be > 0".to_string(),
            ));
        }
        if self.scoring.trap_threshold < self.scoring.tarpit_threshold {
            return Err(ConfigError::Validation(
                "scoring.trap_threshold must be >= scoring.tarpit_threshold".to_string(),
            ));
        }
        if self.scoring.trap_ttl_secs == 0 {
            return Err(ConfigError::Validation(
                "scoring.trap_ttl_secs must be > 0".to_string(),
            ));
        }
        if self.scoring.ip_bucket_weight_percent > 100
            || self.scoring.subnet_bucket_weight_percent > 100
        {
            return Err(ConfigError::Validation(
                "scoring bucket weight percents must be <= 100".to_string(),
            ));
        }
        if self.upstream_connect_timeout_secs == 0 || self.upstream_request_timeout_secs == 0 {
            return Err(ConfigError::Validation(
                "upstream timeouts must be > 0".to_string(),
            ));
        }
        if self.mode == Mode::Enforce
            && (self.canary.secret.trim().len() < 16
                || self.canary.secret.contains("ganti")
                || self.canary.secret.contains("change-me"))
        {
            return Err(ConfigError::Validation(
                "canary.secret is a placeholder or too short for enforce mode; \
                 set a long random secret (AGENT_TRAP_CANARY_SECRET)"
                    .to_string(),
            ));
        }
        if self.canary.secret.trim().is_empty() {
            return Err(ConfigError::Validation(
                "canary.secret must not be empty".to_string(),
            ));
        }
        if !self.alerts.webhook_url.is_empty() {
            let wh: hyper::Uri = self.alerts.webhook_url.parse().map_err(|e| {
                ConfigError::Validation(format!(
                    "invalid alerts.webhook_url '{}': {e}",
                    self.alerts.webhook_url
                ))
            })?;
            if wh.scheme_str() != Some("http") && wh.scheme_str() != Some("https") {
                return Err(ConfigError::Validation(
                    "alerts.webhook_url must start with http:// or https://".to_string(),
                ));
            }
        }

        Ok(())
    }

    pub fn listen_addr(&self) -> Result<SocketAddr, ConfigError> {
        self.listen.parse::<SocketAddr>().map_err(|e| {
            ConfigError::Validation(format!("invalid listen address '{}': {e}", self.listen))
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_example_config() {
        let raw = include_str!("../config.example.toml");
        let cfg = Config::from_toml_str(raw).expect("example config should be valid");
        assert_eq!(cfg.mode, Mode::Monitor);
        assert_eq!(cfg.scoring.tarpit_threshold, 30);
        assert_eq!(cfg.scoring.trap_threshold, 60);
    }

    #[test]
    fn accepts_https_upstream_and_webhook() {
        let raw = r#"
listen = "127.0.0.1:8080"
upstream = "https://example.com"
[alerts]
webhook_url = "https://discord.com/api/webhooks/123/abc"
"#;
        assert!(Config::from_toml_str(raw).is_ok());
    }

    #[test]
    fn rejects_placeholder_secret_in_enforce_mode() {
        let raw = r#"
listen = "127.0.0.1:8080"
upstream = "http://127.0.0.1:3000"
mode = "enforce"
"#;
        assert!(Config::from_toml_str(raw).is_err());
    }

    #[test]
    fn rejects_unknown_fields() {
        let raw = r#"
listen = "127.0.0.1:8080"
upstream = "http://127.0.0.1:3000"
modee = "enforce"
"#;
        assert!(Config::from_toml_str(raw).is_err());
    }

    #[test]
    fn rejects_invalid_thresholds() {
        let raw = r#"
listen = "127.0.0.1:8080"
upstream = "http://127.0.0.1:3000"
[scoring]
tarpit_threshold = 80
trap_threshold = 40
"#;
        assert!(Config::from_toml_str(raw).is_err());
    }
}
