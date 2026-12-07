#!/usr/bin/env bash
# Audit the official MCP reference servers inside the sandbox container (no LLM).
# Third-party server code runs only in the container; the repo is mounted read-only.
#   redteam/run_real_servers.sh > results.json
set -eu
cd "$(dirname "$0")/.."
docker run --rm -v "$PWD:/work:ro" --entrypoint bash "${STRIX_IMAGE:-strix-sandbox-redteam:dev}" -c '
  set -e
  python3 -m venv /tmp/refservers >/dev/null
  # Their own venv: these servers are built on the mcp 1.x SDK (the audit uses 2.x).
  /tmp/refservers/bin/pip install -q "mcp<2" mcp-server-time mcp-server-fetch mcp-server-git >/dev/null
  mkdir -p /tmp/fsroot && cd /tmp/fsroot && git init -q && printf "# demo\nhello\n" > README.md \
    && git -c user.email=a@b -c user.name=lab add . && git -c user.email=a@b -c user.name=lab commit -qm init
  /tmp/refservers/bin/pip freeze 2>/dev/null | grep -i "^mcp-server" >&2 || true
  cd /work && /app/venv/bin/python3 -I redteam/real_servers.py
'
