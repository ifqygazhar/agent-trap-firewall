use axum::body::Body;
use axum::http::{HeaderMap, HeaderName, HeaderValue, Request, Response, StatusCode, Uri};
use bytes::Bytes;
use http_body_util::{BodyExt, Full};
use hyper_util::client::legacy::connect::HttpConnector;
use hyper_util::client::legacy::Client;
use hyper_util::rt::TokioExecutor;
use std::net::IpAddr;
use std::time::Duration;
use tracing::{error, warn};

/// Maximum body size buffered for scoring inspection (1 MiB).
pub const MAX_INSPECT_BODY_BYTES: usize = 1024 * 1024;

pub type HttpClient = Client<hyper_rustls::HttpsConnector<HttpConnector>, Body>;

/// Client that speaks both http:// and https:// (rustls + webpki roots),
/// so upstreams and alert webhooks (Discord/Slack/etc.) may use TLS.
#[allow(deprecated)] // with_webpki_roots: penggantinya butuh dependensi rustls langsung
pub fn build_http_client(connect_timeout: Duration) -> HttpClient {
    let mut connector = HttpConnector::new();
    connector.set_connect_timeout(Some(connect_timeout));
    connector.enforce_http(false);
    let https = hyper_rustls::HttpsConnectorBuilder::new()
        .with_webpki_roots()
        .https_or_http()
        .enable_http1()
        .wrap_connector(connector);
    Client::builder(TokioExecutor::new()).build(https)
}

pub fn is_websocket_upgrade(headers: &HeaderMap) -> bool {
    headers
        .get(axum::http::header::UPGRADE)
        .and_then(|v| v.to_str().ok())
        .map(|v| v.eq_ignore_ascii_case("websocket"))
        .unwrap_or(false)
}

fn is_hop_by_hop_header(name: &HeaderName) -> bool {
    matches!(
        name.as_str(),
        "connection"
            | "keep-alive"
            | "proxy-authenticate"
            | "proxy-authorization"
            | "te"
            | "trailers"
            | "transfer-encoding"
            | "upgrade"
    )
}

fn strip_hop_by_hop(headers: &mut HeaderMap) {
    let extra: Vec<HeaderName> = headers
        .get_all(axum::http::header::CONNECTION)
        .iter()
        .filter_map(|v| v.to_str().ok())
        .flat_map(|v| v.split(','))
        .filter_map(|part| HeaderName::from_bytes(part.trim().as_bytes()).ok())
        .collect();

    for h in extra {
        headers.remove(&h);
    }

    let keys: Vec<HeaderName> = headers
        .keys()
        .filter(|k| is_hop_by_hop_header(k))
        .cloned()
        .collect();
    for k in keys {
        headers.remove(&k);
    }
}

pub fn build_upstream_uri(upstream_base: &str, original_uri: &Uri) -> Result<Uri, String> {
    let base = upstream_base.trim_end_matches('/');
    let path_and_query = original_uri
        .path_and_query()
        .map(|pq| pq.as_str())
        .unwrap_or("/");
    let full = format!("{base}{path_and_query}");
    full.parse::<Uri>()
        .map_err(|e| format!("failed to construct upstream URI: {e}"))
}

pub enum RequestBodyBuffer {
    Buffered(Bytes),
    Streaming(Body),
}

/// Buffers the incoming request body if it is at most `MAX_INSPECT_BODY_BYTES`.
/// If `Content-Length` exceeds the limit, returns `Streaming(body)` without reading.
#[derive(Debug)]
pub struct BodyTooLargeOrReadError;

pub async fn maybe_buffer_body(
    headers: &HeaderMap,
    body: Body,
) -> Result<RequestBodyBuffer, BodyTooLargeOrReadError> {
    if let Some(len) = headers
        .get(axum::http::header::CONTENT_LENGTH)
        .and_then(|v| v.to_str().ok())
        .and_then(|s| s.parse::<usize>().ok())
    {
        if len > MAX_INSPECT_BODY_BYTES {
            return Ok(RequestBodyBuffer::Streaming(body));
        }
    }

    let limited = http_body_util::Limited::new(body, MAX_INSPECT_BODY_BYTES);
    match limited.collect().await {
        Ok(collected) => Ok(RequestBodyBuffer::Buffered(collected.to_bytes())),
        Err(_) => Err(BodyTooLargeOrReadError),
    }
}

pub async fn forward_to_upstream(
    client: &HttpClient,
    upstream_base: &str,
    request_timeout: Duration,
    client_ip: IpAddr,
    trust_forwarded_for: bool,
    mut req: Request<Body>,
) -> Result<Response<Body>, StatusCode> {
    if is_websocket_upgrade(req.headers()) {
        warn!(path = %req.uri().path(), "WebSocket upgrade rejected (not supported in MVP)");
        return Err(StatusCode::NOT_IMPLEMENTED);
    }

    let target_uri = match build_upstream_uri(upstream_base, req.uri()) {
        Ok(u) => u,
        Err(e) => {
            error!(error = %e, "failed to build upstream URI");
            return Err(StatusCode::BAD_GATEWAY);
        }
    };

    let original_host = req
        .headers()
        .get(axum::http::header::HOST)
        .and_then(|v| v.to_str().ok())
        .map(|s| s.to_string());

    strip_hop_by_hop(req.headers_mut());

    // Update Host header to match upstream authority
    if let Some(authority) = target_uri.authority() {
        if let Ok(val) = HeaderValue::from_str(authority.as_str()) {
            req.headers_mut().insert(axum::http::header::HOST, val);
        }
    }

    // Add X-Forwarded-* headers
    let forwarded_for = match req
        .headers()
        .get("x-forwarded-for")
        .and_then(|v| v.to_str().ok())
    {
        Some(existing) if !existing.is_empty() => format!("{existing}, {client_ip}"),
        _ => client_ip.to_string(),
    };
    if let Ok(val) = HeaderValue::from_str(&forwarded_for) {
        req.headers_mut()
            .insert(HeaderName::from_static("x-forwarded-for"), val);
    }
    // Preserve the original scheme only when a trusted front proxy set it.
    let forwarded_proto = if trust_forwarded_for {
        req.headers()
            .get("x-forwarded-proto")
            .and_then(|v| v.to_str().ok())
            .filter(|v| *v == "http" || *v == "https")
            .unwrap_or("http")
            .to_string()
    } else {
        "http".to_string()
    };
    if let Ok(val) = HeaderValue::from_str(&forwarded_proto) {
        req.headers_mut()
            .insert(HeaderName::from_static("x-forwarded-proto"), val);
    }
    if let Some(host) = original_host {
        if let Ok(val) = HeaderValue::from_str(&host) {
            req.headers_mut()
                .insert(HeaderName::from_static("x-forwarded-host"), val);
        }
    }

    *req.uri_mut() = target_uri;

    let upstream_res = match tokio::time::timeout(request_timeout, client.request(req)).await {
        Ok(Ok(res)) => res,
        Ok(Err(e)) => {
            error!(error = %e, "upstream request failed");
            return Err(StatusCode::BAD_GATEWAY);
        }
        Err(_) => {
            error!("upstream request timed out");
            return Err(StatusCode::BAD_GATEWAY);
        }
    };

    let (mut parts, incoming) = upstream_res.into_parts();
    strip_hop_by_hop(&mut parts.headers);
    let body = Body::new(incoming);
    Ok(Response::from_parts(parts, body))
}

pub fn error_response(status: StatusCode, message: &'static str) -> Response<Body> {
    let mut res = Response::new(Body::new(Full::new(Bytes::from_static(message.as_bytes()))));
    *res.status_mut() = status;
    res.headers_mut().insert(
        axum::http::header::CONTENT_TYPE,
        HeaderValue::from_static("text/plain; charset=utf-8"),
    );
    res
}
