use agent_trap::admin;
use agent_trap::proxy::{build_http_client, error_response, forward_to_upstream, HttpClient};
use axum::body::Body;
use axum::extract::{ConnectInfo, State};
use axum::http::{Request, Response, StatusCode};
use axum::routing::{get, post};
use axum::Router;
use http_body_util::BodyExt;
use std::net::SocketAddr;
use std::sync::Arc;
use std::time::Duration;
use tokio::net::TcpListener;

struct ProxyState {
    upstream: String,
    client: HttpClient,
}

async fn start_mock_upstream() -> SocketAddr {
    let app = Router::new()
        .route("/hello", get(|| async { "hello from upstream" }))
        .route(
            "/echo",
            post(|req: Request<Body>| async move {
                let xff = req
                    .headers()
                    .get("x-forwarded-for")
                    .and_then(|v| v.to_str().ok())
                    .unwrap_or("")
                    .to_string();
                let bytes = req
                    .into_body()
                    .collect()
                    .await
                    .map(|c| c.to_bytes())
                    .unwrap_or_default();
                let body = String::from_utf8_lossy(&bytes).to_string();
                format!("xff={xff};body={body}")
            }),
        );

    let listener = TcpListener::bind("127.0.0.1:0")
        .await
        .expect("bind upstream");
    let addr = listener.local_addr().expect("local addr");
    tokio::spawn(async move {
        let _ = axum::serve(listener, app).await;
    });
    addr
}

async fn start_proxy(upstream: String) -> SocketAddr {
    let state = Arc::new(ProxyState {
        upstream,
        client: build_http_client(Duration::from_secs(2)),
    });

    let app = Router::new()
        .route("/healthz", get(admin::healthz))
        .fallback(
            |State(st): State<Arc<ProxyState>>,
             ConnectInfo(addr): ConnectInfo<SocketAddr>,
             req: Request<Body>| async move {
                match forward_to_upstream(
                    &st.client,
                    &st.upstream,
                    Duration::from_secs(5),
                    addr.ip(),
                    false,
                    req,
                )
                .await
                {
                    Ok(resp) => resp,
                    Err(StatusCode::NOT_IMPLEMENTED) => {
                        error_response(StatusCode::NOT_IMPLEMENTED, "Not Implemented\n")
                    }
                    Err(_) => error_response(StatusCode::BAD_GATEWAY, "Bad Gateway\n"),
                }
            },
        )
        .with_state(state);

    let listener = TcpListener::bind("127.0.0.1:0").await.expect("bind proxy");
    let addr = listener.local_addr().expect("local addr");
    tokio::spawn(async move {
        let _ = axum::serve(
            listener,
            app.into_make_service_with_connect_info::<SocketAddr>(),
        )
        .await;
    });
    addr
}

async fn send_req(req: Request<Body>) -> (StatusCode, String) {
    let client = build_http_client(Duration::from_secs(2));
    let res: Response<hyper::body::Incoming> = client.request(req).await.expect("request");
    let status = res.status();
    let body = res.into_body().collect().await.expect("collect").to_bytes();
    (status, String::from_utf8_lossy(&body).to_string())
}

#[tokio::test]
async fn proxy_forwards_get_post_and_healthz() {
    let upstream = start_mock_upstream().await;
    let proxy = start_proxy(format!("http://{upstream}")).await;

    let (status, body) = send_req(
        Request::builder()
            .uri(format!("http://{proxy}/healthz"))
            .body(Body::empty())
            .unwrap(),
    )
    .await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(body, "ok");

    let (status, body) = send_req(
        Request::builder()
            .uri(format!("http://{proxy}/hello"))
            .body(Body::empty())
            .unwrap(),
    )
    .await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(body, "hello from upstream");

    let (status, body) = send_req(
        Request::builder()
            .method("POST")
            .uri(format!("http://{proxy}/echo"))
            .body(Body::from("ping=123"))
            .unwrap(),
    )
    .await;
    assert_eq!(status, StatusCode::OK);
    assert!(body.contains("xff=127.0.0.1"));
    assert!(body.contains("body=ping=123"));
}

#[tokio::test]
async fn proxy_returns_501_on_websocket_and_502_on_dead_upstream() {
    let proxy = start_proxy("http://127.0.0.1:1".to_string()).await;

    let (status, _) = send_req(
        Request::builder()
            .uri(format!("http://{proxy}/ws"))
            .header("Upgrade", "websocket")
            .header("Connection", "Upgrade")
            .body(Body::empty())
            .unwrap(),
    )
    .await;
    assert_eq!(status, StatusCode::NOT_IMPLEMENTED);

    let (status, _) = send_req(
        Request::builder()
            .uri(format!("http://{proxy}/anything"))
            .body(Body::empty())
            .unwrap(),
    )
    .await;
    assert_eq!(status, StatusCode::BAD_GATEWAY);
}
