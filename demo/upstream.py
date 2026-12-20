#!/usr/bin/env python3
"""Simple stdlib-only upstream demo application for Agent Trap Firewall."""

from http.server import BaseHTTPRequestHandler, HTTPServer
import json
import sys


class DemoHandler(BaseHTTPRequestHandler):
    def _send_json(self, code: int, payload: dict) -> None:
        body = json.dumps(payload, indent=2).encode("utf-8")
        self.send_response(code)
        self.send_header("Content-Type", "application/json; charset=utf-8")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def _send_html(self, code: int, html: str) -> None:
        body = html.encode("utf-8")
        self.send_response(code)
        self.send_header("Content-Type", "text/html; charset=utf-8")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def do_GET(self) -> None:
        if self.path == "/" or self.path.startswith("/?"):
            self._send_html(
                200,
                "<!doctype html><html><head><title>Demo App</title></head>"
                "<body><h1>Welcome to the Real Upstream App</h1>"
                "<p>Normal visitors see this page directly through agent-trap.</p>"
                "<ul><li><a href='/api/status'>API Status</a></li></ul>"
                "</body></html>",
            )
        elif self.path.startswith("/api/status"):
            self._send_json(
                200,
                {
                    "service": "demo-upstream",
                    "status": "ok",
                    "path": self.path,
                    "forwarded_for": self.headers.get("X-Forwarded-For", ""),
                },
            )
        else:
            self._send_json(404, {"error": "not_found", "path": self.path})

    def do_POST(self) -> None:
        length = int(self.headers.get("Content-Length", "0"))
        raw = self.rfile.read(length).decode("utf-8", errors="replace")
        self._send_json(
            200,
            {
                "service": "demo-upstream",
                "method": "POST",
                "path": self.path,
                "echo_len": len(raw),
            },
        )

    def log_message(self, fmt: str, *args) -> None:
        sys.stderr.write(f"[demo-upstream] {self.address_string()} - {fmt % args}\n")


if __name__ == "__main__":
    port = int(sys.argv[1]) if len(sys.argv) > 1 else 3000
    server = HTTPServer(("127.0.0.1", port), DemoHandler)
    print(f"Demo upstream listening on http://127.0.0.1:{port}", flush=True)
    try:
        server.serve_forever()
    except KeyboardInterrupt:
        pass
