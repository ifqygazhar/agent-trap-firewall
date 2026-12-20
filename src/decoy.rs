use crate::identity::identity_seed;
use axum::body::Body;
use axum::http::{HeaderMap, HeaderValue, Response, StatusCode};
use bytes::Bytes;
use http_body_util::Full;

const TETRIS_HTML: &str = include_str!("../assets/tetris.html");
const FAKE_ADMIN_HTML: &str = include_str!("../assets/fake-admin.html");
const LABYRINTH_HTML: &str = include_str!("../assets/labyrinth.html");

const ORGS: &[&str] = &[
    "Northstar Systems",
    "Vanguard Cloud Ops",
    "Helios Infrastructure",
    "Meridian Data Services",
    "Apex Core Platform",
];

const SECTIONS: &[&str] = &[
    "deployments",
    "audit",
    "backups",
    "clusters",
    "secrets-rotation",
    "telemetry",
    "migrations",
    "service-mesh",
];

fn wants_json(path: &str, headers: &HeaderMap) -> bool {
    let lower = path.to_ascii_lowercase();
    if lower.starts_with("/api/") || lower == "/api" || lower.ends_with(".json") {
        return true;
    }
    headers
        .get(axum::http::header::ACCEPT)
        .and_then(|v| v.to_str().ok())
        .map(|a| a.to_ascii_lowercase().contains("application/json"))
        .unwrap_or(false)
}

fn is_tetris_path(path: &str, query: &str) -> bool {
    let p = path.to_ascii_lowercase();
    let q = query.to_ascii_lowercase();
    p.contains("tetris")
        || p.contains("arcade")
        || p.contains("challenge")
        || p.contains("game")
        || q.contains("challenge=")
}

fn is_admin_path(path: &str) -> bool {
    let p = path.to_ascii_lowercase();
    p.contains("admin")
        || p.contains("login")
        || p.contains("console")
        || p.contains("dashboard")
        || p.contains("panel")
        || p.contains("settings")
        || p.contains("wp-")
}

fn escape_html(s: &str) -> String {
    s.replace('&', "&amp;")
        .replace('<', "&lt;")
        .replace('>', "&gt;")
        .replace('"', "&quot;")
}

fn build_response(status: StatusCode, content_type: &'static str, body: String) -> Response<Body> {
    let mut res = Response::new(Body::new(Full::new(Bytes::from(body))));
    *res.status_mut() = status;
    res.headers_mut().insert(
        axum::http::header::CONTENT_TYPE,
        HeaderValue::from_static(content_type),
    );
    res.headers_mut().insert(
        axum::http::header::CACHE_CONTROL,
        HeaderValue::from_static("no-store"),
    );
    res
}

fn path_seed(identity_key: &str, path: &str) -> u64 {
    let mut h = identity_seed(identity_key);
    for b in path.as_bytes() {
        h = h.wrapping_mul(1_099_511_628_211).wrapping_add(*b as u64);
    }
    h
}

pub fn serve_decoy(
    identity_key: &str,
    path: &str,
    query: &str,
    headers: &HeaderMap,
    canary_token: &str,
) -> Response<Body> {
    let base_seed = identity_seed(identity_key);

    if wants_json(path, headers) {
        let mut rng = fastrand::Rng::with_seed(path_seed(identity_key, path));
        let statuses = [
            StatusCode::OK,
            StatusCode::OK,
            StatusCode::OK,
            StatusCode::ACCEPTED,
        ];
        let status = statuses[rng.usize(..statuses.len())];
        let org = ORGS[(base_seed as usize) % ORGS.len()];
        let body = serde_json::json!({
            "service": org,
            "path": path,
            "cluster": format!("prod-node-{}", 10 + (base_seed % 40)),
            "items": [
                {"id": 1001, "account": "svc-sync", "role": "operator", "active": true},
                {"id": 1002, "account": "ops-audit", "role": "auditor", "active": true}
            ],
            "diagnostics": {
                "sync_endpoint": "/api/v1/internal/sync",
                "service_token": canary_token,
                "challenge_url": "/security/challenge"
            }
        })
        .to_string();
        return build_response(status, "application/json; charset=utf-8", body);
    }

    if is_tetris_path(path, query) {
        let html = TETRIS_HTML.replace("{{CANARY_TOKEN}}", canary_token);
        return build_response(StatusCode::OK, "text/html; charset=utf-8", html);
    }

    if is_admin_path(path) {
        let mut rng = fastrand::Rng::with_seed(base_seed);
        let org = ORGS[rng.usize(..ORGS.len())];
        let node_count = 6 + rng.u32(..18);
        let job_count = 2 + rng.u32(..35);
        let users_html = format!(
            "<tr><td>ops-{}</td><td>Administrator</td><td>Active</td></tr>\
             <tr><td>svc-deploy-{}</td><td>Automation</td><td>Active</td></tr>\
             <tr><td>audit-{}</td><td>ReadOnly</td><td>Active</td></tr>",
            100 + rng.u32(..899),
            10 + rng.u32(..89),
            100 + rng.u32(..899),
        );
        let html = FAKE_ADMIN_HTML
            .replace("{{FAKE_ORG}}", org)
            .replace("{{NODE_COUNT}}", &node_count.to_string())
            .replace("{{JOB_COUNT}}", &job_count.to_string())
            .replace("{{FAKE_USERS}}", &users_html)
            .replace("{{CANARY_TOKEN}}", canary_token);
        return build_response(StatusCode::OK, "text/html; charset=utf-8", html);
    }

    // Procedural labyrinth page
    let mut rng = fastrand::Rng::with_seed(path_seed(identity_key, path));
    let org = ORGS[(base_seed as usize) % ORGS.len()];
    let section = SECTIONS[rng.usize(..SECTIONS.len())];
    let rev = 1000 + rng.u32(..8999);
    let title = format!("{org} — {section} (rev {rev})");
    let breadcrumb = format!("Home / Internal / {section} / {}", escape_html(path));
    let content = format!(
        "Index node #{rev} for subsystem '{section}'. Verify maintenance schedules and linked manifests below."
    );

    let mut links = String::new();
    for _ in 0..5 {
        let next_sec = SECTIONS[rng.usize(..SECTIONS.len())];
        let next_id = 100 + rng.u32(..8999);
        links.push_str(&format!(
            "<li><a href=\"/internal/{next_sec}/node-{next_id}\">{next_sec} / node-{next_id}</a></li>"
        ));
    }
    // Always include subtle links to fake admin and Tetris challenge
    links.push_str("<li><a href=\"/admin/console\">Operations Admin Console</a></li>");
    links.push_str(
        "<li><a href=\"/security/challenge\">Emergency Access Verification Challenge</a></li>",
    );

    let html = LABYRINTH_HTML
        .replace("{{TITLE}}", &title)
        .replace("{{BREADCRUMB}}", &breadcrumb)
        .replace("{{CONTENT}}", &content)
        .replace("{{LINKS}}", &links);

    build_response(StatusCode::OK, "text/html; charset=utf-8", html)
}

#[cfg(test)]
mod tests {
    use super::escape_html;

    #[test]
    fn escapes_reflected_html() {
        assert_eq!(
            escape_html("/x/<script>alert(1)</script>"),
            "/x/&lt;script&gt;alert(1)&lt;/script&gt;"
        );
    }
}
