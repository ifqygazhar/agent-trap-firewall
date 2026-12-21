import { FAKE_ADMIN_HTML, LABYRINTH_HTML, TETRIS_HTML } from "./assets.js";
import { identitySeed } from "./identity.js";

const ORGS = [
  "Northstar Systems",
  "Vanguard Cloud Ops",
  "Helios Infrastructure",
  "Meridian Data Services",
  "Apex Core Platform",
] as const;

const SECTIONS = [
  "deployments",
  "audit",
  "backups",
  "clusters",
  "secrets-rotation",
  "telemetry",
  "migrations",
  "service-mesh",
] as const;

class SeededRng {
  private state: bigint;

  constructor(seed: bigint) {
    this.state = seed & 0xffffffffffffffffn;
  }

  nextU64(): bigint {
    this.state = (this.state + 0x9e3779b97f4a7c15n) & 0xffffffffffffffffn;
    let z = this.state;
    z = ((z ^ (z >> 30n)) * 0xbf58476d1ce4e5b9n) & 0xffffffffffffffffn;
    z = ((z ^ (z >> 27n)) * 0x94d049bb133111ebn) & 0xffffffffffffffffn;
    return (z ^ (z >> 31n)) & 0xffffffffffffffffn;
  }

  nextInt(maxExclusive: number): number {
    return Number(this.nextU64() % BigInt(maxExclusive));
  }
}

function pathSeed(baseSeed: bigint, path: string): bigint {
  let h = baseSeed;
  const bytes = new TextEncoder().encode(path);
  for (let i = 0; i < bytes.length; i += 1) {
    h = (h * 1_099_511_628_211n + BigInt(bytes[i]!)) & 0xffffffffffffffffn;
  }
  return h;
}

function wantsJson(path: string, headers: Headers): boolean {
  const lower = path.toLowerCase();
  if (lower.startsWith("/api/") || lower === "/api" || lower.endsWith(".json")) {
    return true;
  }
  const accept = headers.get("accept") ?? "";
  return accept.toLowerCase().includes("application/json");
}

function isTetrisPath(path: string, query: string): boolean {
  const p = path.toLowerCase();
  const q = query.toLowerCase();
  return (
    p.includes("tetris") ||
    p.includes("arcade") ||
    p.includes("challenge") ||
    p.includes("game") ||
    q.includes("challenge=")
  );
}

function isAdminPath(path: string): boolean {
  const p = path.toLowerCase();
  return (
    p.includes("admin") ||
    p.includes("login") ||
    p.includes("console") ||
    p.includes("dashboard") ||
    p.includes("panel") ||
    p.includes("settings") ||
    p.includes("wp-")
  );
}

export function escapeHtml(s: string): string {
  return s
    .replaceAll("&", "&amp;")
    .replaceAll("<", "&lt;")
    .replaceAll(">", "&gt;")
    .replaceAll('"', "&quot;");
}

function buildResponse(
  status: number,
  contentType: string,
  body: string
): Response {
  return new Response(body, {
    status,
    headers: {
      "content-type": contentType,
      "cache-control": "no-store",
    },
  });
}

export async function serveDecoy(
  identityKey: string,
  path: string,
  query: string,
  headers: Headers,
  canaryToken: string
): Promise<Response> {
  const baseSeed = await identitySeed(identityKey);

  if (wantsJson(path, headers)) {
    const rng = new SeededRng(pathSeed(baseSeed, path));
    const statuses = [200, 200, 200, 202] as const;
    const status = statuses[rng.nextInt(statuses.length)]!;
    const org = ORGS[Number(baseSeed % BigInt(ORGS.length))]!;
    const body = JSON.stringify({
      service: org,
      path,
      cluster: `prod-node-${10 + Number(baseSeed % 40n)}`,
      items: [
        { id: 1001, account: "svc-sync", role: "operator", active: true },
        { id: 1002, account: "ops-audit", role: "auditor", active: true },
      ],
      diagnostics: {
        sync_endpoint: "/api/v1/internal/sync",
        service_token: canaryToken,
        challenge_url: "/security/challenge",
      },
    });
    return buildResponse(status, "application/json; charset=utf-8", body);
  }

  if (isTetrisPath(path, query)) {
    const html = TETRIS_HTML.replaceAll("{{CANARY_TOKEN}}", canaryToken);
    return buildResponse(200, "text/html; charset=utf-8", html);
  }

  if (isAdminPath(path)) {
    const rng = new SeededRng(baseSeed);
    const org = ORGS[rng.nextInt(ORGS.length)]!;
    const nodeCount = 6 + rng.nextInt(18);
    const jobCount = 2 + rng.nextInt(35);
    const usersHtml =
      `<tr><td>ops-${100 + rng.nextInt(899)}</td><td>Administrator</td><td>Active</td></tr>` +
      `<tr><td>svc-deploy-${10 + rng.nextInt(89)}</td><td>Automation</td><td>Active</td></tr>` +
      `<tr><td>audit-${100 + rng.nextInt(899)}</td><td>ReadOnly</td><td>Active</td></tr>`;

    const html = FAKE_ADMIN_HTML.replaceAll("{{FAKE_ORG}}", org)
      .replaceAll("{{NODE_COUNT}}", String(nodeCount))
      .replaceAll("{{JOB_COUNT}}", String(jobCount))
      .replaceAll("{{FAKE_USERS}}", usersHtml)
      .replaceAll("{{CANARY_TOKEN}}", canaryToken);
    return buildResponse(200, "text/html; charset=utf-8", html);
  }

  // Procedural labyrinth page
  const rng = new SeededRng(pathSeed(baseSeed, path));
  const org = ORGS[Number(baseSeed % BigInt(ORGS.length))]!;
  const section = SECTIONS[rng.nextInt(SECTIONS.length)]!;
  const rev = 1000 + rng.nextInt(8999);
  const title = `${org} — ${section} (rev ${rev})`;
  const breadcrumb = `Home / Internal / ${section} / ${escapeHtml(path)}`;
  const content = `Index node #${rev} for subsystem '${section}'. Verify maintenance schedules and linked manifests below.`;

  let links = "";
  for (let i = 0; i < 5; i += 1) {
    const nextSec = SECTIONS[rng.nextInt(SECTIONS.length)]!;
    const nextId = 100 + rng.nextInt(8999);
    links += `<li><a href="/internal/${nextSec}/node-${nextId}">${nextSec} / node-${nextId}</a></li>`;
  }
  links += `<li><a href="/admin/console">Operations Admin Console</a></li>`;
  links += `<li><a href="/security/challenge">Emergency Access Verification Challenge</a></li>`;

  const html = LABYRINTH_HTML.replaceAll("{{TITLE}}", title)
    .replaceAll("{{BREADCRUMB}}", breadcrumb)
    .replaceAll("{{CONTENT}}", content)
    .replaceAll("{{LINKS}}", links);

  return buildResponse(200, "text/html; charset=utf-8", html);
}
