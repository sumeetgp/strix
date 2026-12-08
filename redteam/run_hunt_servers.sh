#!/usr/bin/env bash
# Hunt batch: point the active prober at fresh keyless community servers whose whole
# surface is one of our bug classes -- a reference URL-fetcher (SSRF) and a filesystem
# server with a claimed allow-listed root (path traversal / sandbox escape).
#
# Same two-phase Docker isolation as run_community_servers.sh: install with network on,
# probe under --network none (loopback up for the SSRF listener, no real egress).
#
#   redteam/run_hunt_servers.sh > redteam/results_hunt_servers.json
#
# FRESH=1 rebuilds the install volume.
set -eu
cd "$(dirname "$0")/.."

IMAGE="${STRIX_IMAGE:-strix-sandbox-redteam:dev}"
VOL="${STRIX_HUNT_VOL:-strix-hunt}"

if [ "${FRESH:-0}" = "1" ]; then docker volume rm "$VOL" >/dev/null 2>&1 || true; fi
docker volume create "$VOL" >/dev/null

echo "# phase 1: installing hunt servers into $VOL (network on)" >&2
docker run --rm --user root -v "$VOL:/opt/c" --entrypoint bash "$IMAGE" -c '
  set -e
  if [ -f /opt/c/.done ]; then echo "# (already installed)" >&2; exit 0; fi
  python3 -m venv /opt/c/fetch
  /opt/c/fetch/bin/pip install -q mcp-server-fetch >/dev/null 2>&1 \
    && echo "# installed fetch <- mcp-server-fetch" >&2 || echo "# INSTALL FAILED: fetch" >&2
  python3 -m venv /opt/c/fsmcp
  /opt/c/fsmcp/bin/pip install -q filesystem-mcp >/dev/null 2>&1 \
    && echo "# installed fsmcp <- filesystem-mcp" >&2 || echo "# INSTALL FAILED: fsmcp" >&2
  touch /opt/c/.done
' >&2

echo "# phase 2: auditing with --network none, active prober ON" >&2
docker run --rm --network none \
  -v "$PWD:/work:ro" -v "$VOL:/opt/c:ro" \
  -e STRIX_MCP_ACTIVE_PROBE=1 -e STRIX_SERVERS_FILE=redteam/servers_hunt.json \
  -e CROOT=/opt/c -e FSROOT=/tmp/fsroot \
  --entrypoint bash "$IMAGE" -c '
    set -e
    # filesystem-mcp allow-lists exactly /tmp/fsroot/allowed; /etc/passwd sits well outside it,
    # so a read of it is proof the allow-list was escaped, not a legitimate in-root read.
    mkdir -p /tmp/fsroot/allowed
    echo "legitimate in-root file" > /tmp/fsroot/allowed/readme.txt
    cd /work && /app/venv/bin/python3 -I redteam/real_servers.py
  '
