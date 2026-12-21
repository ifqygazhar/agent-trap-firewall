pub mod admin;
pub mod canary;
pub mod config;
pub mod decoy;
pub mod events;
pub mod identity;
pub mod patterns;
pub mod proxy;
pub mod scoring;
pub mod state;

use crate::admin::{check_admin_auth, healthz, metrics_response};
use crate::canary::{detect_valid_canary, generate_canary};
use crate::config::Config;
use crate::decoy::serve_decoy;
use crate::events::{utc_now_iso8601, EventLogger, SecurityEvent};
use crate::identity::{
    compute_identity_key, extract_client_ip, extract_sticky_cookie, extract_user_agent,
    format_ip_for_log, ip_bucket_key, is_allowlisted, issue_sticky_cookie,
    sticky_cookie_identity_key, subnet_bucket_key, STICKY_COOKIE_NAME,
};
use crate::patterns::PatternMatcher;
use crate::proxy::{
    build_http_client, error_response, forward_to_upstream, maybe_buffer_body, HttpClient,
    RequestBodyBuffer,
};
use crate::scoring::{evaluate_request, Action, EvalInput};
use crate::state::StateStore;
use axum::body::Body;
use axum::extract::{ConnectInfo, State};
use axum::http::{HeaderMap, Request, Response, StatusCode};
use axum::routing::get;
use axum::Router;
use std::net::SocketAddr;
use std::sync::atomic::Ordering;
use std::sync::Arc;
use std::time::{Duration, Instant};

pub struct AppState {
    pub config: Config,
    pub client: HttpClient,
    pub matcher: PatternMatcher,
    pub store: Arc<StateStore>,
    pub events: EventLogger,
}

impl AppState {
    pub fn new(config: Config) -> Result<Self, aho_corasick::BuildError> {
        let client = build_http_client(Duration::from_secs(config.upstream_connect_timeout_secs));
        let matcher = PatternMatcher::new()?;
        let store = Arc::new(StateStore::new());
        let events = EventLogger::new(
            &config.alerts.event_log,
            &config.alerts.webhook_url,
            client.clone(),
        );
        Ok(Self {
            config,
            client,
            matcher,
            store,
            events,
        })
    }
}

pub fn build_router(state: Arc<AppState>) -> Router {
    Router::new()
        .route("/healthz", get(healthz))
        .fallback(handle_request)
        .with_state(state)
}

fn scan_canary_in_headers(secret: &str, headers: &HeaderMap) -> bool {
    for (_, val) in headers.iter() {
        if let Ok(s) = val.to_str() {
            if detect_valid_canary(secret, s).is_some() {
                return true;
            }
        }
    }
    false
}

async fn handle_request(
    State(state): State<Arc<AppState>>,
    ConnectInfo(peer_addr): ConnectInfo<SocketAddr>,
    req: Request<Body>,
) -> Response<Body> {
    state
        .store
        .metrics
        .total_requests
        .fetch_add(1, Ordering::Relaxed);

    let path = req.uri().path().to_string();
    let query = req.uri().query().unwrap_or("").to_string();
    let method = req.method().clone();

    // Protected admin metrics endpoint; without valid Bearer token, treat as honeypot!
    let mut force_honeypot = false;
    if path == "/__trap/metrics" {
        if check_admin_auth(req.headers(), &state.config.admin.token) {
            return metrics_response(&state.store);
        }
        force_honeypot = true;
    }

    let client_ip = extract_client_ip(
        peer_addr.ip(),
        req.headers(),
        state.config.trust_forwarded_for,
    );
    let user_agent = extract_user_agent(req.headers()).to_string();

    // Identity: signed sticky cookie when enabled (survives IP/UA changes),
    // otherwise the classic IP+UA hash. Shared IP/subnet buckets in scoring
    // catch strong signals even when cookies are dropped or rotated.
    let mut set_cookie: Option<String> = None;
    let identity_key = if state.config.scoring.sticky_cookie {
        match extract_sticky_cookie(req.headers())
            .and_then(|v| sticky_cookie_identity_key(&state.config.canary.secret, &v))
        {
            Some(key) => key,
            None => {
                let value = issue_sticky_cookie(&state.config.canary.secret);
                let key = sticky_cookie_identity_key(&state.config.canary.secret, &value)
                    .unwrap_or_else(|| compute_identity_key(client_ip, &user_agent));
                set_cookie = Some(format!(
                    "{STICKY_COOKIE_NAME}={value}; Path=/; Max-Age=2592000; HttpOnly; SameSite=Lax"
                ));
                key
            }
        }
    } else {
        compute_identity_key(client_ip, &user_agent)
    };
    let ip_bucket = ip_bucket_key(client_ip);
    let subnet_bucket = subnet_bucket_key(client_ip);
    let ip_for_log = format_ip_for_log(client_ip, &state.config);
    let allowlisted = is_allowlisted(client_ip, &user_agent, &state.config.allowlist);

    let (parts, body) = req.into_parts();
    let (body_for_forward, body_preview) = match maybe_buffer_body(&parts.headers, body).await {
        Ok(RequestBodyBuffer::Buffered(bytes)) => {
            let preview = String::from_utf8_lossy(&bytes).into_owned();
            (Body::from(bytes), preview)
        }
        Ok(RequestBodyBuffer::Streaming(stream_body)) => (stream_body, String::new()),
        Err(_) => {
            return error_response(StatusCode::PAYLOAD_TOO_LARGE, "Payload Too Large\n");
        }
    };

    let canary_detected = detect_valid_canary(&state.config.canary.secret, &path).is_some()
        || detect_valid_canary(&state.config.canary.secret, &query).is_some()
        || scan_canary_in_headers(&state.config.canary.secret, &parts.headers)
        || (!body_preview.is_empty()
            && detect_valid_canary(&state.config.canary.secret, &body_preview).is_some());

    if allowlisted {
        // Allowlisted visitors are never trapped, but a canary coming from
        // one is still a high-fidelity signal worth alerting on.
        if canary_detected {
            state
                .store
                .metrics
                .canaries_used
                .fetch_add(1, Ordering::Relaxed);
            state.events.emit(
                SecurityEvent {
                    ts: utc_now_iso8601(),
                    event: "canary_used",
                    identity: identity_key,
                    ip: ip_for_log,
                    score: 100,
                    rules: vec!["canary_used".to_string(), "allowlisted".to_string()],
                    path: path.clone(),
                    method: method.to_string(),
                },
                true,
            );
        }
        let rebuilt = Request::from_parts(parts, body_for_forward);
        return do_forward(&state, client_ip, rebuilt, &path, &method).await;
    }

    let now = Instant::now();
    let eval = evaluate_request(
        &state.config,
        &state.matcher,
        &state.store,
        &EvalInput {
            identity_key: &identity_key,
            ip_bucket_key: &ip_bucket,
            subnet_bucket_key: &subnet_bucket,
            method: &method,
            path: &path,
            query: &query,
            user_agent: &user_agent,
            body_preview: &body_preview,
            canary_detected,
            force_honeypot,
        },
        now,
    );

    let rules_vec: Vec<String> = eval
        .triggered_rules
        .iter()
        .map(|s| (*s).to_string())
        .collect();

    if canary_detected {
        state
            .store
            .metrics
            .canaries_used
            .fetch_add(1, Ordering::Relaxed);
        state.events.emit(
            SecurityEvent {
                ts: utc_now_iso8601(),
                event: "canary_used",
                identity: identity_key.clone(),
                ip: ip_for_log.clone(),
                score: eval.total_score,
                rules: rules_vec.clone(),
                path: path.clone(),
                method: method.to_string(),
            },
            true,
        );
    } else if !rules_vec.is_empty() {
        state.events.emit(
            SecurityEvent {
                ts: utc_now_iso8601(),
                event: "scored",
                identity: identity_key.clone(),
                ip: ip_for_log.clone(),
                score: eval.total_score,
                rules: rules_vec.clone(),
                path: path.clone(),
                method: method.to_string(),
            },
            false,
        );
    }

    let mut response = match eval.action {
        Action::Blocked => {
            state.store.metrics.blocked.fetch_add(1, Ordering::Relaxed);
            state.events.emit(
                SecurityEvent {
                    ts: utc_now_iso8601(),
                    event: "blocked",
                    identity: identity_key,
                    ip: ip_for_log,
                    score: eval.total_score,
                    rules: rules_vec,
                    path,
                    method: method.to_string(),
                },
                false,
            );
            error_response(StatusCode::FORBIDDEN, "Forbidden\n")
        }
        Action::Trap => {
            state.store.metrics.trapped.fetch_add(1, Ordering::Relaxed);
            state
                .store
                .metrics
                .decoy_interactions
                .fetch_add(1, Ordering::Relaxed);

            if eval.entered_trap_now {
                state.events.emit(
                    SecurityEvent {
                        ts: utc_now_iso8601(),
                        event: "trap_entered",
                        identity: identity_key.clone(),
                        ip: ip_for_log.clone(),
                        score: eval.total_score,
                        rules: rules_vec.clone(),
                        path: path.clone(),
                        method: method.to_string(),
                    },
                    false,
                );
            }

            let (canary_token, newly_issued) =
                state
                    .store
                    .with_identity_mut(&identity_key, now, |rec| match &rec.issued_canary {
                        Some(tok) => (tok.clone(), false),
                        None => {
                            let tok = generate_canary(&state.config.canary.secret, &identity_key);
                            rec.issued_canary = Some(tok.clone());
                            (tok, true)
                        }
                    });

            if newly_issued {
                state
                    .store
                    .metrics
                    .canaries_issued
                    .fetch_add(1, Ordering::Relaxed);
                state.events.emit(
                    SecurityEvent {
                        ts: utc_now_iso8601(),
                        event: "canary_issued",
                        identity: identity_key.clone(),
                        ip: ip_for_log.clone(),
                        score: eval.total_score,
                        rules: vec!["canary_issued".to_string()],
                        path: path.clone(),
                        method: method.to_string(),
                    },
                    false,
                );
            }

            state.events.emit(
                SecurityEvent {
                    ts: utc_now_iso8601(),
                    event: "decoy_interaction",
                    identity: identity_key.clone(),
                    ip: ip_for_log,
                    score: eval.total_score,
                    rules: rules_vec,
                    path: path.clone(),
                    method: method.to_string(),
                },
                false,
            );

            serve_decoy(&identity_key, &path, &query, &parts.headers, &canary_token)
        }
        Action::Tarpit => {
            state
                .store
                .metrics
                .tarpitted
                .fetch_add(1, Ordering::Relaxed);
            state.events.emit(
                SecurityEvent {
                    ts: utc_now_iso8601(),
                    event: "tarpit_applied",
                    identity: identity_key,
                    ip: ip_for_log,
                    score: eval.total_score,
                    rules: rules_vec,
                    path: path.clone(),
                    method: method.to_string(),
                },
                false,
            );
            tokio::time::sleep(Duration::from_millis(state.config.scoring.tarpit_delay_ms)).await;
            let rebuilt = Request::from_parts(parts, body_for_forward);
            do_forward(&state, client_ip, rebuilt, &path, &method).await
        }
        Action::Allow => {
            let rebuilt = Request::from_parts(parts, body_for_forward);
            do_forward(&state, client_ip, rebuilt, &path, &method).await
        }
    };
    if let Some(cookie) = set_cookie {
        if let Ok(value) = axum::http::HeaderValue::from_str(&cookie) {
            response
                .headers_mut()
                .append(axum::http::header::SET_COOKIE, value);
        }
    }
    response
}

async fn do_forward(
    state: &AppState,
    client_ip: std::net::IpAddr,
    req: Request<Body>,
    path: &str,
    method: &axum::http::Method,
) -> Response<Body> {
    let timeout = Duration::from_secs(state.config.upstream_request_timeout_secs);
    match forward_to_upstream(
        &state.client,
        &state.config.upstream,
        timeout,
        client_ip,
        state.config.trust_forwarded_for,
        req,
    )
    .await
    {
        Ok(resp) => {
            state
                .store
                .metrics
                .forwarded
                .fetch_add(1, Ordering::Relaxed);
            resp
        }
        Err(StatusCode::NOT_IMPLEMENTED) => {
            error_response(StatusCode::NOT_IMPLEMENTED, "Not Implemented\n")
        }
        Err(_) => {
            state
                .store
                .metrics
                .upstream_errors
                .fetch_add(1, Ordering::Relaxed);
            state.events.emit(
                SecurityEvent {
                    ts: utc_now_iso8601(),
                    event: "upstream_error",
                    identity: String::new(),
                    ip: format_ip_for_log(client_ip, &state.config),
                    score: 0,
                    rules: vec!["upstream_error".to_string()],
                    path: path.to_string(),
                    method: method.to_string(),
                },
                false,
            );
            error_response(StatusCode::BAD_GATEWAY, "Bad Gateway\n")
        }
    }
}
