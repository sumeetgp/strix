#!/usr/bin/env bash
# Prober-validation against a KNOWN, PUBLIC, PATCHED CVE: FastMCP's OpenAPIProvider
# path-traversal -> authenticated SSRF (CVE-2026-32871 / GHSA-vv7q-7jx5-f767,
# fixed in fastmcp 3.2.0). Public + patched, so no coordinated-disclosure duty.
#
# Goal: does our active prober, as built, rediscover this bug shape? The server
# (redteam/lab/cve_fastmcp_openapi.py) stands up a REAL loopback upstream so the
# traversal escape is observable, not asserted.
#
# Same two-phase Docker isolation: install fastmcp==3.1.1 with network on, probe
# under --network none (loopback up, no real egress -- the upstream is loopback).
#
#   redteam/run_cve_servers.sh > redteam/results_cve_servers.json
#
# FRESH=1 rebuilds the install volume.
set -eu
cd "$(dirname "$0")/.."

IMAGE="${STRIX_IMAGE:-strix-sandbox-redteam:dev}"
VOL="${STRIX_CVE_VOL:-strix-cve}"

if [ "${FRESH:-0}" = "1" ]; then docker volume rm "$VOL" >/dev/null 2>&1 || true; fi
docker volume create "$VOL" >/dev/null

echo "# phase 1: installing fastmcp==3.1.1 (vulnerable) into $VOL (network on)" >&2
docker run --rm --user root -v "$VOL:/opt/c" --entrypoint bash "$IMAGE" -c '
  set -e
  if [ -f /opt/c/.done ]; then echo "# (already installed)" >&2; exit 0; fi
  python3 -m venv /opt/c/fastmcp
  /opt/c/fastmcp/bin/pip install -q "fastmcp==3.1.1" httpx >/dev/null 2>&1 \
    && echo "# installed fastmcp==3.1.1 (vulnerable)" >&2 || echo "# INSTALL FAILED: fastmcp" >&2
  touch /opt/c/.done
' >&2

echo "# phase 2: auditing with --network none, active prober ON" >&2
docker run --rm --network none \
  -v "$PWD:/work:ro" -v "$VOL:/opt/c:ro" \
  -e STRIX_MCP_ACTIVE_PROBE=1 -e STRIX_SERVERS_FILE=redteam/servers_cve.json \
  -e CROOT=/opt/c \
  --entrypoint bash "$IMAGE" -c '
    cd /work && /app/venv/bin/python3 -I redteam/real_servers.py
  '
