#!/usr/bin/env bash
# Long-tail sweep: candidates mined from the mcp-research 1,000-repo registry scan
# (results/tool_text.jsonl), filtered for keyless servers with real path/URL/command/db
# surface, that are published to npm by name (so "install" means a normal `npm install
# <name>`, not cloning arbitrary repo code -- the published tarball is still untrusted,
# which is exactly what the two-phase --network none jail is for).
#
# Same two-phase Docker isolation as the other batches: install with network on, probe
# under --network none (loopback only).
#
#   redteam/run_sweep_servers.sh > redteam/results_sweep_servers.json
#
# FRESH=1 rebuilds the install volume.
set -eu
cd "$(dirname "$0")/.."

IMAGE="${STRIX_IMAGE:-strix-sandbox-redteam:dev}"
VOL="${STRIX_SWEEP_VOL:-strix-sweep}"

if [ "${FRESH:-0}" = "1" ]; then docker volume rm "$VOL" >/dev/null 2>&1 || true; fi
docker volume create "$VOL" >/dev/null

echo "# phase 1: installing sweep servers into $VOL (network on)" >&2
docker run --rm --user root -v "$VOL:/opt/c" --entrypoint bash "$IMAGE" -c '
  set -e
  if [ -f /opt/c/.done ]; then echo "# (already installed)" >&2; exit 0; fi
  for pkg in mcp-gitlab godot-mcp pendpost; do
    mkdir -p "/opt/c/$pkg" && cd "/opt/c/$pkg"
    npm init -y >/dev/null 2>&1
    npm install "$pkg" >/dev/null 2>&1 \
      && echo "# installed $pkg" >&2 || echo "# INSTALL FAILED: $pkg" >&2
  done
  touch /opt/c/.done
' >&2

echo "# phase 2: auditing with --network none, active prober ON" >&2
docker run --rm --network none \
  -v "$PWD:/work:ro" -v "$VOL:/opt/c:ro" \
  -e STRIX_MCP_ACTIVE_PROBE=1 -e STRIX_SERVERS_FILE=redteam/servers_sweep.json \
  -e CROOT=/opt/c \
  --entrypoint bash "$IMAGE" -c '
    mkdir -p /tmp/pendpost_root
    cd /work && /app/venv/bin/python3 -I redteam/real_servers.py
  '
