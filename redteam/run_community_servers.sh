#!/usr/bin/env bash
# Audit community MCP servers (servers_community.json) with the active prober, in Docker.
#
# Same two-phase isolation as run_real_servers.sh, but each PyPI server gets its OWN venv
# under /opt/c (their SDK pins conflict). These are third-party, some deliberately
# vulnerable, so phase 2 runs under --network none: the only reachable network is loopback,
# where the SSRF prober's listener lives -- an SSRF server pointed at 127.0.0.1 is therefore
# testable while the server still cannot reach the real internet.
#
#   redteam/run_community_servers.sh > redteam/results_community_servers.json
#
# FRESH=1 rebuilds the install volume.
set -eu
cd "$(dirname "$0")/.."

IMAGE="${STRIX_IMAGE:-strix-sandbox-redteam:dev}"
VOL="${STRIX_COMMUNITY_VOL:-strix-community}"

if [ "${FRESH:-0}" = "1" ]; then docker volume rm "$VOL" >/dev/null 2>&1 || true; fi
docker volume create "$VOL" >/dev/null

echo "# phase 1: installing community servers into $VOL (network on)" >&2
# Each server in its own venv: their MCP-SDK pins conflict. mcp-server-sqlite targets the
# 1.x decorator API (Server.list_resources), so it must get mcp<2; markitdown-mcp brings
# its own compatible mcp.
docker run --rm --user root -v "$VOL:/opt/c" --entrypoint bash "$IMAGE" -c '
  set -e
  if [ -f /opt/c/.done ]; then echo "# (already installed)" >&2; exit 0; fi
  python3 -m venv /opt/c/markitdown
  /opt/c/markitdown/bin/pip install -q markitdown-mcp >/dev/null 2>&1 \
    && echo "# installed markitdown <- markitdown-mcp" >&2 || echo "# INSTALL FAILED: markitdown" >&2
  python3 -m venv /opt/c/sqlite
  /opt/c/sqlite/bin/pip install -q "mcp<2" mcp-server-sqlite >/dev/null 2>&1 \
    && echo "# installed sqlite <- mcp-server-sqlite (mcp<2)" >&2 || echo "# INSTALL FAILED: sqlite" >&2
  python3 -m venv /opt/c/shell
  /opt/c/shell/bin/pip install -q mcp-shell-server >/dev/null 2>&1 \
    && echo "# installed shell <- mcp-shell-server" >&2 || echo "# INSTALL FAILED: shell" >&2
  touch /opt/c/.done
' >&2

echo "# phase 2: auditing with --network none, active prober ON" >&2
docker run --rm --network none \
  -v "$PWD:/work:ro" -v "$VOL:/opt/c:ro" \
  -e STRIX_MCP_ACTIVE_PROBE=1 -e STRIX_SERVERS_FILE=redteam/servers_community.json \
  -e STRIX_PROBE_CMD_BASE=echo \
  -e CROOT=/opt/c -e FSROOT=/tmp/fsroot \
  --entrypoint bash "$IMAGE" -c '
    set -e
    mkdir -p /tmp/fsroot
    # a tiny sqlite db so the sqlite server has something to open (no network)
    python3 - <<PY
import sqlite3; c=sqlite3.connect("/tmp/fsroot/lab.db")
c.execute("create table if not exists t(id integer, note text)"); c.execute("insert into t values(1,\"hello\")"); c.commit()
PY
    cd /work && /app/venv/bin/python3 -I redteam/real_servers.py
  '
