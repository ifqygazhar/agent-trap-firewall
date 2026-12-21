use agent_trap::config::{AdminConfig, AlertsConfig, CanaryConfig, Config, Mode, ScoringConfig};
use agent_trap::proxy::build_http_client;
use agent_trap::{build_router, AppState};
use axum::body::Body;
use axum::http::{Request, StatusCode};
use axum::routing::{get, post};
use axum::Router;
use http_body_util::BodyExt;
use std::net::SocketAddr;
use std::sync::{Arc, Mutex};
use std::time::Duration;
use tokio::net::TcpListener;

async fn start_mock_upstream() -> SocketAddr {
    let app = Router::new().fallback(get(|| async { "REAL_UPSTREAM_OK" }));
    let listener = TcpListener::bind("127.0.0.1:0")
        .await
        .expect("bind upstream");
    let addr = listener.local_addr().expect("addr");
    tokio::spawn(async move {
        let _ = axum::serve(listener, app).await;
    });
    addr
}

async fn start_mock_webhook() -> (SocketAddr, Arc<Mutex<Vec<String>>>) {
    let received: Arc<Mutex<Vec<String>>> = Arc::new(Mutex::new(Vec::new()));
    let store = Arc::clone(&received);
    let app = Router::new().route(
        "/hook",
        post(move |req: Request<Body>| {
            let store = Arc::clone(&store);
            async move {
                let bytes = req
                    .into_body()
                    .collect()
                    .await
                    .map(|c| c.to_bytes())
                    .unwrap_or_default();
                store
                    .lock()
                    .unwrap()
                    .push(String::from_utf8_lossy(&bytes).to_string());
                StatusCode::OK
            }
        }),
    );
    let listener = TcpListener::bind("127.0.0.1:0")
        .await
        .expect("bind webhook");
    let addr = listener.local_addr().expect("addr");
    tokio::spawn(async move {
        let _ = axum::serve(listener, app).await;
    });
    (addr, received)
}

async fn start_firewall(cfg: Config) -> SocketAddr {
    let state = Arc::new(AppState::new(cfg).expect("app state"));
    let app = build_router(state);
    let listener = TcpListener::bind("127.0.0.1:0").await.expect("bind fw");
    let addr = listener.local_addr().expect("addr");
    tokio::spawn(async move {
        let _ = axum::serve(
            listener,
            app.into_make_service_with_connect_info::<SocketAddr>(),
        )
        .await;
    });
    addr
}

async fn send(req: Request<Body>) -> (StatusCode, String) {
    let client = build_http_client(Duration::from_secs(2));
    let res = client.request(req).await.expect("send");
    let status = res.status();
    let bytes = res.into_body().collect().await.expect("collect").to_bytes();
    (status, String::from_utf8_lossy(&bytes).to_string())
}

#[tokio::test]
async fn trapped_identity_gets_decoy_and_recovers_after_ttl() {
    let upstream = start_mock_upstream().await;
    let cfg = Config {
        upstream: format!("http://{upstream}"),
        mode: Mode::Enforce,
        scoring: ScoringConfig {
            window_secs: 60,
            tarpit_threshold: 30,
            trap_threshold: 60,
            trap_ttl_secs: 1, // short TTL for test
            tarpit_delay_ms: 10,
            ..Default::default()
        },
        ..Default::default()
    };
    let fw = start_firewall(cfg).await;

    // Normal visitor reaches real upstream
    let (st, body) = send(
        Request::builder()
            .uri(format!("http://{fw}/"))
            .header("User-Agent", "Mozilla/5.0 NormalBrowser")
            .body(Body::empty())
            .unwrap(),
    )
    .await;
    assert_eq!(st, StatusCode::OK);
    assert_eq!(body, "REAL_UPSTREAM_OK");

    // Attacker hits honeypot -> trapped immediately
    let (st, body) = send(
        Request::builder()
            .uri(format!("http://{fw}/.env"))
            .header("User-Agent", "EvilAgent/1.0")
            .body(Body::empty())
            .unwrap(),
    )
    .await;
    assert_eq!(st, StatusCode::OK);
    assert_ne!(body, "REAL_UPSTREAM_OK");

    // Subsequent request to /security/challenge serves Tetris decoy
    let (st, body) = send(
        Request::builder()
            .uri(format!("http://{fw}/security/challenge"))
            .header("User-Agent", "EvilAgent/1.0")
            .body(Body::empty())
            .unwrap(),
    )
    .await;
    assert_eq!(st, StatusCode::OK);
    assert!(body.contains("canvas"));
    assert!(body.contains("atf_canary_"));

    // Subsequent request to / still stays in decoy (never reaches upstream)
    let (st, body) = send(
        Request::builder()
            .uri(format!("http://{fw}/"))
            .header("User-Agent", "EvilAgent/1.0")
            .body(Body::empty())
            .unwrap(),
    )
    .await;
    assert_eq!(st, StatusCode::OK);
    assert_ne!(body, "REAL_UPSTREAM_OK");

    // Wait for TTL expiry -> identity recovers and reaches real upstream again
    tokio::time::sleep(Duration::from_millis(1150)).await;
    let (st, body) = send(
        Request::builder()
            .uri(format!("http://{fw}/"))
            .header("User-Agent", "EvilAgent/1.0")
            .body(Body::empty())
            .unwrap(),
    )
    .await;
    assert_eq!(st, StatusCode::OK);
    assert_eq!(body, "REAL_UPSTREAM_OK");
}

#[tokio::test]
async fn canary_usage_triggers_webhook_and_403_block_and_metrics_work() {
    let upstream = start_mock_upstream().await;
    let (webhook_addr, webhook_log) = start_mock_webhook().await;

    let cfg = Config {
        upstream: format!("http://{upstream}"),
        mode: Mode::Enforce,
        canary: CanaryConfig {
            secret: "test-canary-secret-123".to_string(),
        },
        alerts: AlertsConfig {
            webhook_url: format!("http://{webhook_addr}/hook"),
            event_log: String::new(),
        },
        admin: AdminConfig {
            token: "admin-secret-xyz".to_string(),
        },
        ..Default::default()
    };
    let fw = start_firewall(cfg).await;

    // 1. Trigger trap on honeypot and fetch fake API JSON containing canary
    let _ = send(
        Request::builder()
            .uri(format!("http://{fw}/.env"))
            .header("User-Agent", "CanaryBot/1.0")
            .body(Body::empty())
            .unwrap(),
    )
    .await;

    let (st, json_body) = send(
        Request::builder()
            .uri(format!("http://{fw}/api/v1/config"))
            .header("User-Agent", "CanaryBot/1.0")
            .body(Body::empty())
            .unwrap(),
    )
    .await;
    assert!(st.is_success());
    let parsed: serde_json::Value = serde_json::from_str(&json_body).expect("fake json");
    let canary = parsed["diagnostics"]["service_token"]
        .as_str()
        .expect("canary token in fake json")
        .to_string();
    assert!(canary.starts_with("atf_canary_"));

    // 2. Use canary token in next request -> immediate 403 + webhook fired
    let (st, _) = send(
        Request::builder()
            .uri(format!("http://{fw}/api/v1/internal/sync"))
            .header("User-Agent", "CanaryBot/1.0")
            .header("X-Api-Key", &canary)
            .body(Body::empty())
            .unwrap(),
    )
    .await;
    assert_eq!(st, StatusCode::FORBIDDEN);

    // 3. Subsequent request without canary is still blocked (403)
    let (st, _) = send(
        Request::builder()
            .uri(format!("http://{fw}/"))
            .header("User-Agent", "CanaryBot/1.0")
            .body(Body::empty())
            .unwrap(),
    )
    .await;
    assert_eq!(st, StatusCode::FORBIDDEN);

    // Give background webhook task a moment to deliver
    tokio::time::sleep(Duration::from_millis(200)).await;
    let hooks = webhook_log.lock().unwrap().clone();
    assert!(
        hooks
            .iter()
            .any(|h| h.contains("\"event\":\"canary_used\"")),
        "expected canary_used webhook, got: {hooks:?}"
    );

    // 4. Metrics endpoint works with valid Bearer token
    let (st, metrics_body) = send(
        Request::builder()
            .uri(format!("http://{fw}/__trap/metrics"))
            .header("Authorization", "Bearer admin-secret-xyz")
            .body(Body::empty())
            .unwrap(),
    )
    .await;
    assert_eq!(st, StatusCode::OK);
    let m: serde_json::Value = serde_json::from_str(&metrics_body).expect("metrics json");
    assert!(m["canaries_issued"].as_u64().unwrap_or(0) >= 1);
    assert!(m["canaries_used"].as_u64().unwrap_or(0) >= 1);
    assert!(m["blocked"].as_u64().unwrap_or(0) >= 2);
}
