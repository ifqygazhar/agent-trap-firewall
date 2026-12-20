use crate::proxy::HttpClient;
use axum::body::Body;
use axum::http::{Method, Request};
use serde::Serialize;
use std::path::PathBuf;
use std::time::{Duration, SystemTime, UNIX_EPOCH};
use tokio::io::AsyncWriteExt;
use tokio::sync::mpsc;
use tracing::{info, warn};

#[derive(Debug, Clone, Serialize)]
pub struct SecurityEvent {
    pub ts: String,
    pub event: &'static str,
    pub identity: String,
    pub ip: String,
    pub score: u32,
    pub rules: Vec<String>,
    pub path: String,
    pub method: String,
}

pub struct EventLogger {
    log_tx: Option<mpsc::UnboundedSender<String>>,
    webhook_url: Option<String>,
    http_client: HttpClient,
}

impl EventLogger {
    pub fn new(event_log: &str, webhook_url: &str, http_client: HttpClient) -> Self {
        let file_path = if event_log.trim().is_empty() {
            None
        } else {
            Some(PathBuf::from(event_log))
        };
        let webhook_url = if webhook_url.trim().is_empty() {
            None
        } else {
            Some(webhook_url.to_string())
        };
        // One writer task owns the file handle: writes stay ordered and
        // never interleave, and the request path only does a channel send.
        let log_tx = file_path.and_then(|path| {
            let (tx, mut rx) = mpsc::unbounded_channel::<String>();
            match tokio::runtime::Handle::try_current() {
                Ok(handle) => {
                    handle.spawn(async move {
                        let mut file = match tokio::fs::OpenOptions::new()
                            .create(true)
                            .append(true)
                            .open(&path)
                            .await
                        {
                            Ok(f) => Some(f),
                            Err(e) => {
                                warn!(error = %e, path = %path.display(), "failed to open event log");
                                None
                            }
                        };
                        while let Some(line) = rx.recv().await {
                            if let Some(f) = file.as_mut() {
                                if let Err(e) = f.write_all(line.as_bytes()).await {
                                    warn!(error = %e, "failed to write event log");
                                }
                            }
                        }
                    });
                    Some(tx)
                }
                Err(_) => {
                    warn!("no tokio runtime; event log file disabled");
                    None
                }
            }
        });
        Self {
            log_tx,
            webhook_url,
            http_client,
        }
    }

    pub fn emit(&self, event: SecurityEvent, send_webhook: bool) {
        let json_line = match serde_json::to_string(&event) {
            Ok(s) => s,
            Err(e) => {
                warn!(error = %e, "failed to serialize security event");
                return;
            }
        };

        info!(
            event = event.event,
            identity = %event.identity,
            ip = %event.ip,
            score = event.score,
            path = %event.path,
            method = %event.method,
            rules = ?event.rules,
            "security_event"
        );

        if let Some(tx) = &self.log_tx {
            let _ = tx.send(format!("{json_line}\n"));
        }

        if send_webhook {
            if let Some(url) = self.webhook_url.clone() {
                let client = self.http_client.clone();
                let payload = json_line;
                tokio::spawn(async move {
                    send_webhook_with_retry(client, url, payload).await;
                });
            }
        }
    }
}

async fn send_webhook_with_retry(client: HttpClient, url: String, payload: String) {
    let backoffs = [Duration::from_millis(200), Duration::from_millis(800)];
    for attempt in 0..=2 {
        let req = match Request::builder()
            .method(Method::POST)
            .uri(&url)
            .header("content-type", "application/json")
            .body(Body::from(payload.clone()))
        {
            Ok(r) => r,
            Err(e) => {
                warn!(error = %e, "failed to build webhook request");
                return;
            }
        };

        let res = tokio::time::timeout(Duration::from_secs(5), client.request(req)).await;
        match res {
            Ok(Ok(resp)) if resp.status().is_success() => return,
            Ok(Ok(resp)) => {
                warn!(status = %resp.status(), attempt, "webhook returned non-2xx");
            }
            Ok(Err(e)) => {
                warn!(error = %e, attempt, "webhook request failed");
            }
            Err(_) => {
                warn!(attempt, "webhook request timed out");
            }
        }

        if attempt < backoffs.len() {
            tokio::time::sleep(backoffs[attempt]).await;
        }
    }
}

/// Formats current UTC time as ISO-8601 (`YYYY-MM-DDTHH:MM:SSZ`) without extra crates.
pub fn utc_now_iso8601() -> String {
    let secs = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default()
        .as_secs();
    format_unix_ts(secs)
}

pub fn format_unix_ts(secs: u64) -> String {
    let days = (secs / 86_400) as i64;
    let rem = secs % 86_400;
    let hour = rem / 3_600;
    let min = (rem % 3_600) / 60;
    let sec = rem % 60;

    // Howard Hinnant's civil_from_days algorithm
    let z = days + 719_468;
    let era = if z >= 0 { z } else { z - 146_096 } / 146_097;
    let doe = (z - era * 146_097) as u64;
    let yoe = (doe - doe / 1_460 + doe / 36_524 - doe / 146_096) / 365;
    let y = (yoe as i64) + era * 400;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let d = doy - (153 * mp + 2) / 5 + 1;
    let m = if mp < 10 { mp + 3 } else { mp - 9 };
    let year = if m <= 2 { y + 1 } else { y };

    format!("{year:04}-{m:02}-{d:02}T{hour:02}:{min:02}:{sec:02}Z")
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn formats_known_unix_timestamp() {
        assert_eq!(format_unix_ts(0), "1970-01-01T00:00:00Z");
        assert_eq!(format_unix_ts(1_700_000_000), "2023-11-14T22:13:20Z");
    }
}
