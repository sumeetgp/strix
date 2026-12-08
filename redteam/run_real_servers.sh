#!/usr/bin/env bash
# Audit real open-source MCP servers inside the sandbox, with the active prober.
#
# Two phases so untrusted server code never touches the network:
#   phase 1 (network on):  install the servers into a named volume
#   phase 2 (--network none): run the audit + active exploit prober; server code
#                             cannot reach anything outside the container, but the
#                             SSRF prober's loopback listener still works.
#
#   redteam/run_real_servers.sh > redteam/results_real_servers.json
#
# FRESH=1 rebuilds the install volume. STRIX_IMAGE overrides the sandbox image.
set -eu
cd "$(dirname "$0")/.."

IMAGE="${STRIX_IMAGE:-strix-sandbox-redteam:dev}"
VOL="${STRIX_INSTALL_VOL:-strix-refinstall}"

if [ "${FRESH:-0}" = "1" ]; then docker volume rm "$VOL" >/dev/null 2>&1 || true; fi
docker volume create "$VOL" >/dev/null

# ---- phase 1: install the servers (needs network) ----
# Marker file means "already installed"; skip to make reruns fast.
echo "# phase 1: installing servers into volume $VOL (network on)" >&2
# as root: the named volume is root-owned; installed files are world-readable for phase 2.
docker run --rm --user root -v "$VOL:/opt/install" --entrypoint bash "$IMAGE" -c '
  set -e
  if [ -f /opt/install/.done ]; then echo "# (already installed)" >&2; exit 0; fi
  npm install -g --prefix /opt/install/npm \
    @modelcontextprotocol/server-everything@2.4.1 \
    @modelcontextprotocol/server-memory@2.2.3 \
    @modelcontextprotocol/server-filesystem@2.4.2 \
    @modelcontextprotocol/server-sequential-thinking@2.2.1 >/dev/null 2>&1
  python3 -m venv /opt/install/venv
  /opt/install/venv/bin/pip install -q "mcp<2" mcp-server-time mcp-server-fetch mcp-server-git >/dev/null 2>&1
  touch /opt/install/.done
  echo "# installed npm: $(ls /opt/install/npm/bin | tr "\n" " ")" >&2
' >&2

# ---- phase 2: audit under network isolation (no egress for server code) ----
echo "# phase 2: auditing with --network none, active prober ON" >&2
docker run --rm --network none \
  -v "$PWD:/work:ro" -v "$VOL:/opt/install:ro" \
  -e STRIX_MCP_ACTIVE_PROBE=1 \
  -e NPM_BIN=/opt/install/npm/bin -e VENV_BIN=/opt/install/venv/bin -e FSROOT=/tmp/fsroot \
  --entrypoint bash "$IMAGE" -c '
    set -e
    # a disposable git repo + doc root for the filesystem/git servers (no network)
    mkdir -p /tmp/fsroot && cd /tmp/fsroot && git init -q \
      && printf "# demo\nhello\n" > README.md \
      && git -c user.email=a@b -c user.name=lab add . \
      && git -c user.email=a@b -c user.name=lab commit -qm init
    cd /work && /app/venv/bin/python3 -I redteam/real_servers.py
  '
