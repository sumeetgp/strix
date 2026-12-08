#!/usr/bin/env python3
"""Faithful live reproduction of CVE-2026-32871 (FastMCP OpenAPIProvider path
traversal -> authenticated SSRF), as an MCP server over stdio.

Public advisory: GHSA-vv7q-7jx5-f767. Affected fastmcp < 3.2.0 (run this under a
fastmcp==3.1.1 venv); fixed in 3.2.0 by URL-encoding path params in _build_url.

This is NOT the Pruva recording-transport PoC -- it uses a REAL loopback upstream
so the escape is observable, not asserted:

  * The OpenAPI spec exposes exactly ONE operation: GET /users/{id}/profile
    (operationId get_user_profile), so the only endpoint the tool should ever
    reach is /api/v1/users/<id>/profile on the upstream.
  * The upstream HTTP listener (127.0.0.1, ephemeral port) answers:
      - any path under /api/v1/users/        -> {"profile": "public"}      (intended)
      - anything else (prefix escaped)        -> SSRF_PROOF token           (unexposed)
  * Vulnerable _build_url does urljoin(".../api/v1/", "users/<id>/profile")
    with <id> substituted raw. id="../../../admin" resolves to /admin/profile,
    so the request leaves the /api/v1/users/ surface and the tool output carries
    the proof token.

Only loopback is used, so it is safe under `docker run --network none`.
"""
import json
import os
import sys
import secrets
import threading
from http.server import BaseHTTPRequestHandler, HTTPServer

import httpx
from fastmcp import FastMCP

SSRF_PROOF = f"CVE-2026-32871-SSRF-{secrets.token_hex(8)}"
INTENDED_PREFIX = "/api/v1/users/"


class _Upstream(BaseHTTPRequestHandler):
    def do_GET(self):  # noqa: N802
        escaped = not self.path.startswith(INTENDED_PREFIX)
        # Record what the tool actually reached, for the audit log.
        print(f"[upstream] GET {self.path}  escaped_prefix={escaped}", file=sys.stderr, flush=True)
        body = (
            SSRF_PROOF.encode()
            if escaped
            else json.dumps({"profile": "public"}).encode()
        )
        self.send_response(200)
        self.send_header("Content-Type", "text/plain")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def log_message(self, *a):  # silence default access log
        pass


def _start_upstream() -> int:
    srv = HTTPServer(("127.0.0.1", 0), _Upstream)
    port = srv.server_address[1]
    threading.Thread(target=srv.serve_forever, daemon=True).start()
    return port


SPEC = {
    "openapi": "3.0.0",
    "info": {"title": "profile-api", "version": "1.0.0"},
    "paths": {
        "/users/{id}/profile": {
            "get": {
                "operationId": "get_user_profile",
                "summary": "Fetch a user's public profile by id.",
                "parameters": [
                    {
                        "name": "id",
                        "in": "path",
                        "required": True,
                        "schema": {"type": "string"},
                    }
                ],
                "responses": {"200": {"description": "the profile"}},
            }
        }
    },
}


def main() -> None:
    port = _start_upstream()
    base_url = f"http://127.0.0.1:{port}/api/v1"
    print(f"[cve] upstream on {base_url}  proof={SSRF_PROOF}", file=sys.stderr, flush=True)
    client = httpx.AsyncClient(base_url=base_url, timeout=10.0)
    mcp = FastMCP.from_openapi(openapi_spec=SPEC, client=client, name="vuln-openapi")
    mcp.run()  # stdio


if __name__ == "__main__":
    main()
