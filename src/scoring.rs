use crate::config::{Config, Mode};
use crate::patterns::{
    has_path_traversal, is_login_path, is_sensitive_path, url_decode_once, PatternMatcher,
};
use crate::state::{ScoreEvent, StateStore};
use axum::http::Method;
use std::time::{Duration, Instant};

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Action {
    Allow,
    Tarpit,
    Trap,
    Blocked,
}

#[derive(Debug, Clone)]
pub struct EvalInput<'a> {
    pub identity_key: &'a str,
    pub ip_bucket_key: &'a str,
    pub subnet_bucket_key: &'a str,
    pub method: &'a Method,
    pub path: &'a str,
    pub query: &'a str,
    pub user_agent: &'a str,
    pub body_preview: &'a str,
    pub canary_detected: bool,
    pub force_honeypot: bool,
}

#[derive(Debug, Clone)]
pub struct EvalResult {
    pub action: Action,
    pub raw_action: Action,
    pub total_score: u32,
    pub triggered_rules: Vec<&'static str>,
    pub entered_trap_now: bool,
    pub already_trapped: bool,
}

pub fn evaluate_request(
    cfg: &Config,
    matcher: &PatternMatcher,
    store: &StateStore,
    input: &EvalInput<'_>,
    now: Instant,
) -> EvalResult {
    let window = Duration::from_secs(cfg.scoring.window_secs);
    let trap_ttl = Duration::from_secs(cfg.scoring.trap_ttl_secs);
    let block_ttl = Duration::from_secs(24 * 60 * 60);

    let decoded_path = url_decode_once(input.path, false);
    let decoded_query = url_decode_once(input.query, true);
    let decoded_body = if input.body_preview.is_empty() {
        String::new()
    } else {
        url_decode_once(input.body_preview, true)
    };

    let path_lower = decoded_path.to_ascii_lowercase();
    let is_honeypot = input.force_honeypot
        || cfg.honeypot.paths.iter().any(|hp| {
            path_lower == hp.to_ascii_lowercase()
                || path_lower.starts_with(&format!("{}/", hp.to_ascii_lowercase()))
        });

    let combined_for_patterns = format!("{decoded_path} {decoded_query} {decoded_body}");
    let pattern_hits = matcher.count_distinct_payload_matches(&combined_for_patterns);
    let traversal = has_path_traversal(&format!("{decoded_path}?{decoded_query}"));
    let scanner_ua = matcher.is_scanner_user_agent(input.user_agent);
    let missing_ua = input.user_agent.trim().is_empty();
    let sensitive = is_sensitive_path(&decoded_path);
    let login_post = *input.method == Method::POST && is_login_path(&decoded_path);

    // Shared buckets: a trap/block earned under a different User-Agent or
    // cookie from this IP (or subnet) still applies to this request.
    if !input.canary_detected && cfg.mode == Mode::Enforce {
        let bucket_state = |key: &str| {
            store.with_identity_mut(key, now, |rec| {
                rec.prune(now, window);
                (
                    rec.is_blocked(now),
                    rec.is_trapped(now),
                    rec.current_score(),
                )
            })
        };
        let (ip_blocked, ip_trapped, ip_score) = bucket_state(input.ip_bucket_key);
        let (_, net_trapped, net_score) = bucket_state(input.subnet_bucket_key);
        if ip_blocked {
            return EvalResult {
                action: Action::Blocked,
                raw_action: Action::Blocked,
                total_score: ip_score,
                triggered_rules: vec!["shared_ip_blocked"],
                entered_trap_now: false,
                already_trapped: false,
            };
        }
        if ip_trapped || net_trapped {
            return EvalResult {
                action: Action::Trap,
                raw_action: Action::Trap,
                total_score: ip_score.max(net_score),
                triggered_rules: vec![if ip_trapped {
                    "shared_ip_trap"
                } else {
                    "shared_subnet_trap"
                }],
                entered_trap_now: false,
                already_trapped: true,
            };
        }
    }

    let (mut result, strong_points) = store.with_identity_mut(input.identity_key, now, |rec| {
        rec.prune(now, window);
        rec.total_requests = rec.total_requests.saturating_add(1);
        rec.request_timestamps.push_back(now);

        if rec.is_blocked(now) {
            return (
                EvalResult {
                    action: if cfg.mode == Mode::Enforce {
                        Action::Blocked
                    } else {
                        Action::Allow
                    },
                    raw_action: Action::Blocked,
                    total_score: rec.current_score(),
                    triggered_rules: vec!["blocked"],
                    entered_trap_now: false,
                    already_trapped: false,
                },
                0,
            );
        }

        let was_trapped = rec.is_trapped(now);
        let mut triggered: Vec<&'static str> = Vec::new();

        if input.canary_detected {
            rec.score_events.push(ScoreEvent {
                rule_id: "canary_used",
                points: 100,
                at: now,
            });
            triggered.push("canary_used");
            if cfg.mode == Mode::Enforce {
                rec.blocked_until = Some(now + block_ttl);
            }
            let total_score = rec.current_score();
            return (
                EvalResult {
                    action: if cfg.mode == Mode::Enforce {
                        Action::Blocked
                    } else {
                        Action::Allow
                    },
                    raw_action: Action::Blocked,
                    total_score,
                    triggered_rules: triggered,
                    entered_trap_now: false,
                    already_trapped: was_trapped,
                },
                100,
            );
        }

        // If already trapped in enforce mode, keep them trapped without needing to re-score
        if was_trapped {
            return (
                EvalResult {
                    action: if cfg.mode == Mode::Enforce {
                        Action::Trap
                    } else {
                        Action::Allow
                    },
                    raw_action: Action::Trap,
                    total_score: rec.current_score(),
                    triggered_rules: triggered,
                    entered_trap_now: false,
                    already_trapped: true,
                },
                0,
            );
        }

        let mut strong_points: u32 = 0;
        if is_honeypot {
            strong_points = strong_points.saturating_add(100);
            rec.score_events.push(ScoreEvent {
                rule_id: "honeypot_path",
                points: 100,
                at: now,
            });
            triggered.push("honeypot_path");
        }

        if pattern_hits > 0 {
            let pts = ((pattern_hits as u32).saturating_mul(25)).min(50);
            strong_points = strong_points.saturating_add(pts);
            rec.score_events.push(ScoreEvent {
                rule_id: "payload_pattern",
                points: pts,
                at: now,
            });
            triggered.push("payload_pattern");
        }

        if traversal {
            strong_points = strong_points.saturating_add(40);
            rec.score_events.push(ScoreEvent {
                rule_id: "path_traversal",
                points: 40,
                at: now,
            });
            triggered.push("path_traversal");
        }

        if sensitive {
            rec.sensitive_paths.insert(path_lower, now);
            if rec.sensitive_paths.len() >= 5
                && rec.award_with_cooldown("sensitive_enumeration", now, Duration::from_secs(60))
            {
                rec.score_events.push(ScoreEvent {
                    rule_id: "sensitive_enumeration",
                    points: 30,
                    at: now,
                });
                triggered.push("sensitive_enumeration");
            }
        }

        if login_post {
            rec.login_post_timestamps.push_back(now);
            if rec.login_post_timestamps.len() >= 10
                && rec.award_with_cooldown("auth_bruteforce", now, Duration::from_secs(60))
            {
                rec.score_events.push(ScoreEvent {
                    rule_id: "auth_bruteforce",
                    points: 40,
                    at: now,
                });
                triggered.push("auth_bruteforce");
            }
        }

        if rec.request_timestamps.len() > 120
            && rec.award_with_cooldown("high_rate", now, Duration::from_secs(60))
        {
            rec.score_events.push(ScoreEvent {
                rule_id: "high_rate",
                points: 20,
                at: now,
            });
            triggered.push("high_rate");
        }

        if missing_ua {
            rec.score_events.push(ScoreEvent {
                rule_id: "missing_user_agent",
                points: 5,
                at: now,
            });
            triggered.push("missing_user_agent");
        }

        if scanner_ua {
            rec.score_events.push(ScoreEvent {
                rule_id: "scanner_user_agent",
                points: 30,
                at: now,
            });
            triggered.push("scanner_user_agent");
        }

        let total_score = rec.current_score();
        let mut entered_trap_now = false;
        let raw_action = if total_score >= cfg.scoring.trap_threshold {
            if cfg.mode == Mode::Enforce {
                rec.trapped_until = Some(now + trap_ttl);
            }
            entered_trap_now = cfg.mode == Mode::Enforce;
            Action::Trap
        } else if total_score >= cfg.scoring.tarpit_threshold {
            Action::Tarpit
        } else {
            Action::Allow
        };

        let action = match cfg.mode {
            Mode::Monitor => Action::Allow,
            Mode::Enforce => raw_action,
        };

        (
            EvalResult {
                action,
                raw_action,
                total_score,
                triggered_rules: triggered,
                entered_trap_now,
                already_trapped: false,
            },
            strong_points,
        )
    });

    // Mirror strong signals into the shared IP/subnet buckets. Weak
    // signals (rate, scanner UA, enumeration) stay per-identity so shared
    // NAT/CGNAT addresses are not punished for one visitor's behavior.
    if strong_points > 0 {
        let apply_bucket = |key: &str, weight_percent: u32, rule: &'static str| -> bool {
            let points = strong_points.saturating_mul(weight_percent) / 100;
            if points == 0 {
                return false;
            }
            store.with_identity_mut(key, now, |rec| {
                rec.prune(now, window);
                rec.score_events.push(ScoreEvent {
                    rule_id: rule,
                    points,
                    at: now,
                });
                if cfg.mode == Mode::Enforce {
                    if input.canary_detected && rule == "shared_ip_signal" {
                        rec.blocked_until = Some(now + block_ttl);
                    } else if rec.current_score() >= cfg.scoring.trap_threshold
                        && !rec.is_trapped(now)
                    {
                        rec.trapped_until = Some(now + trap_ttl);
                    }
                }
                rec.is_trapped(now) || rec.is_blocked(now)
            })
        };
        let ip_bucket_trapped = apply_bucket(
            input.ip_bucket_key,
            cfg.scoring.ip_bucket_weight_percent,
            "shared_ip_signal",
        );
        let net_bucket_trapped = apply_bucket(
            input.subnet_bucket_key,
            cfg.scoring.subnet_bucket_weight_percent,
            "shared_subnet_signal",
        );
        if cfg.mode == Mode::Enforce
            && (ip_bucket_trapped || net_bucket_trapped)
            && matches!(result.action, Action::Allow | Action::Tarpit)
        {
            result.action = Action::Trap;
            result.raw_action = Action::Trap;
            result.entered_trap_now = true;
            result.triggered_rules.push(if ip_bucket_trapped {
                "shared_ip_trap"
            } else {
                "shared_subnet_trap"
            });
        }
    }

    result
}
