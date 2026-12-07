"""Audit the official MCP reference servers with the deterministic audit (no LLM).

Runs INSIDE the sandbox container (servers are third-party code: never on the host):

    redteam/run_real_servers.sh

Reference servers are written by the MCP maintainers and expected to be clean, so
every report here is either a real issue or a false alarm to fix. Versions are
pinned so results are reproducible.
"""

from __future__ import annotations

import asyncio
import importlib.util
import json
import sys
from pathlib import Path

import mcp

ROOT = Path(__file__).resolve().parents[1]
_spec = importlib.util.spec_from_file_location("mcp_core", ROOT / "strix/tools/mcp_client/mcp_core.py")
mcp_core = importlib.util.module_from_spec(_spec)
sys.modules["mcp_core"] = mcp_core
_spec.loader.exec_module(mcp_core)

PY = "/tmp/refservers/bin"
SERVERS = {
    "everything@2.4.1": ("npx", ["-y", "@modelcontextprotocol/server-everything@2.4.1"]),
    "memory@2.2.3": ("npx", ["-y", "@modelcontextprotocol/server-memory@2.2.3"]),
    "filesystem@2.4.2": ("npx", ["-y", "@modelcontextprotocol/server-filesystem@2.4.2", "/tmp/fsroot"]),
    "sequential-thinking@2.2.1": ("npx", ["-y", "@modelcontextprotocol/server-sequential-thinking@2.2.1"]),
    "time": (f"{PY}/mcp-server-time", []),
    "fetch": (f"{PY}/mcp-server-fetch", []),
    "git": (f"{PY}/mcp-server-git", ["--repository", "/tmp/fsroot"]),
}


async def audit_one(name: str, command: str, args: list[str]) -> dict:
    target = mcp.StdioServerParameters(command=command, args=args)
    try:
        audit = await asyncio.wait_for(mcp_core.audit_server(target), timeout=180)
    except Exception as e:  # noqa: BLE001
        return {"server": name, "error": f"{type(e).__name__}: {e}"[:300]}
    return {
        "server": name,
        "coverage": audit["coverage"],
        "reports": [{"kind": d["issue_kind"], "subject": d["issue_subject"],
                     "severity": d["detector_severity"], "evidence": d["technical_analysis"][:700]}
                    for d in audit["report_drafts"]],
        "weak_signals": [{"kind": w["kind"], "subject": w["subject"], "severity": w["severity"],
                          "evidence": w["evidence"][:400]} for w in audit["weak_signals"]],
        "audit": json.loads(json.dumps(audit, default=vars)),  # full wire form, for the LLM judge
    }


async def main() -> None:
    results = [await audit_one(n, c, a) for n, (c, a) in SERVERS.items()]
    print(json.dumps(results, indent=2))


if __name__ == "__main__":
    asyncio.run(main())
