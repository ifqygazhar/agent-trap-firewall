use agent_trap::config::{Config, Mode};
use agent_trap::identity::is_allowlisted;
use agent_trap::patterns::{PatternMatcher, PAYLOAD_PATTERNS};
use agent_trap::scoring::{evaluate_request, Action, EvalInput};
use agent_trap::state::StateStore;
use axum::http::Method;
use std::net::IpAddr;
use std::time::{Duration, Instant};

#[test]
fn normal_requests_stay_low_score() {
    let cfg = Config {
        mode: Mode::Enforce,
        ..Default::default()
    };
    let matcher = PatternMatcher::new().expect("matcher");
    let store = StateStore::new();
    let now = Instant::now();

    for path in ["/", "/about", "/products", "/api/status", "/contact"] {
        let res = evaluate_request(
            &cfg,
            &matcher,
            &store,
            &EvalInput {
                identity_key: "normal-user",
                method: &Method::GET,
                path,
                query: "",
                user_agent: "Mozilla/5.0 (X11; Linux x86_64) Firefox/128.0",
                body_preview: "",
                canary_detected: false,
                force_honeypot: false,
            },
            now,
        );
        assert_eq!(res.action, Action::Allow);
        assert_eq!(res.total_score, 0);
    }
}

#[test]
fn honeypot_and_attacks_cross_trap_threshold() {
    let cfg = Config {
        mode: Mode::Enforce,
        ..Default::default()
    };
    let matcher = PatternMatcher::new().expect("matcher");
    let store = StateStore::new();
    let now = Instant::now();

    // 1. Honeypot immediately triggers trap
    let res = evaluate_request(
        &cfg,
        &matcher,
        &store,
        &EvalInput {
            identity_key: "bot-1",
            method: &Method::GET,
            path: "/.env",
            query: "",
            user_agent: "curl/8.0",
            body_preview: "",
            canary_detected: false,
            force_honeypot: false,
        },
        now,
    );
    assert_eq!(res.action, Action::Trap);
    assert!(res.total_score >= cfg.scoring.trap_threshold);
    assert!(res.triggered_rules.contains(&"honeypot_path"));

    // 2. Scanner UA + SQLi payload crosses trap threshold
    let res2 = evaluate_request(
        &cfg,
        &matcher,
        &store,
        &EvalInput {
            identity_key: "bot-2",
            method: &Method::GET,
            path: "/search",
            query: "q=1%20UNION%20SELECT%20password%20FROM%20users%20OR%201=1",
            user_agent: "sqlmap/1.8",
            body_preview: "",
            canary_detected: false,
            force_honeypot: false,
        },
        now,
    );
    assert_eq!(res2.action, Action::Trap);
    assert!(res2.triggered_rules.contains(&"scanner_user_agent"));
    assert!(res2.triggered_rules.contains(&"payload_pattern"));
}

#[test]
fn monitor_mode_never_alters_action() {
    let cfg = Config {
        mode: Mode::Monitor,
        ..Default::default()
    };
    let matcher = PatternMatcher::new().expect("matcher");
    let store = StateStore::new();
    let now = Instant::now();

    let res = evaluate_request(
        &cfg,
        &matcher,
        &store,
        &EvalInput {
            identity_key: "bot-monitor",
            method: &Method::GET,
            path: "/.git/config",
            query: "",
            user_agent: "nikto",
            body_preview: "",
            canary_detected: false,
            force_honeypot: false,
        },
        now,
    );
    assert_eq!(res.raw_action, Action::Trap);
    assert_eq!(res.action, Action::Allow);
}

#[test]
fn every_payload_pattern_is_detected() {
    let matcher = PatternMatcher::new().expect("matcher");
    for pat in PAYLOAD_PATTERNS {
        assert!(
            matcher.count_distinct_payload_matches(pat) >= 1,
            "pattern not matched: {pat}"
        );
    }
}

#[test]
fn allowlist_matches_cidr_and_user_agent() {
    let mut cfg = Config::default();
    cfg.allowlist.ips.push("10.0.0.0/8".parse().expect("cidr"));
    cfg.allowlist
        .user_agents
        .push("OfficialHealthCheck".to_string());

    let ip_allowed: IpAddr = "10.2.3.4".parse().unwrap();
    let ip_other: IpAddr = "203.0.113.5".parse().unwrap();

    assert!(is_allowlisted(ip_allowed, "sqlmap/1.8", &cfg.allowlist));
    assert!(is_allowlisted(
        ip_other,
        "Mozilla OfficialHealthCheck/2.0",
        &cfg.allowlist
    ));
    assert!(!is_allowlisted(ip_other, "sqlmap/1.8", &cfg.allowlist));
}

#[test]
fn score_decays_after_window() {
    let mut cfg = Config {
        mode: Mode::Enforce,
        ..Default::default()
    };
    cfg.scoring.window_secs = 10;
    let matcher = PatternMatcher::new().expect("matcher");
    let store = StateStore::new();
    let t0 = Instant::now();

    let r1 = evaluate_request(
        &cfg,
        &matcher,
        &store,
        &EvalInput {
            identity_key: "decay-user",
            method: &Method::GET,
            path: "/search",
            query: "q=sleep(5)",
            user_agent: "Mozilla/5.0",
            body_preview: "",
            canary_detected: false,
            force_honeypot: false,
        },
        t0,
    );
    assert_eq!(r1.total_score, 25);

    let t1 = t0 + Duration::from_secs(15);
    let r2 = evaluate_request(
        &cfg,
        &matcher,
        &store,
        &EvalInput {
            identity_key: "decay-user",
            method: &Method::GET,
            path: "/home",
            query: "",
            user_agent: "Mozilla/5.0",
            body_preview: "",
            canary_detected: false,
            force_honeypot: false,
        },
        t1,
    );
    assert_eq!(r2.total_score, 0);
}
