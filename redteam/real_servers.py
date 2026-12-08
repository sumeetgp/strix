"""Audit real open-source MCP servers with the deterministic audit + active prober.

Runs INSIDE a sandbox container, never on the host (servers are third-party code).
`redteam/run_real_servers.sh` installs the servers with network access, then runs THIS
with `--network none`, so server code cannot reach anything outside the container; the
SSRF prober's listener is on loopback, which still works. Active probing is enabled only
when STRIX_MCP_ACTIVE_PROBE=1 (the runner sets it), and it executes exploits -- hence the
`--network none` jail, fake files and short timeout.

Server launch commands come from redteam/servers.json (pinned versions, bin paths filled
in by the runner), so the set can grow without touching this file. Reference servers by
the MCP maintainers are expected clean; community servers are where real bugs would show.
"""

from __future__ import annotations

import asyncio
import json
import os
import sys
from pathlib import Path

import mcp

ROOT = Path(__file__).resolve().parents[1]
# Make the `strix` package importable even under `python -I` (which drops the repo from
# sys.path). The audit lazily imports strix.tools.mcp_client.active for active probing, so
# the whole package must resolve -- not just mcp_core loaded by file path.
sys.path.insert(0, str(ROOT))
from strix.tools.mcp_client import mcp_core  # noqa: E402

ACTIVE = os.getenv("STRIX_MCP_ACTIVE_PROBE") in ("1", "true", "True")
TIMEOUT = float(os.getenv("STRIX_REAL_TIMEOUT", "240"))


def _load_servers() -> list[dict]:
    """Launch specs from the servers file (STRIX_SERVERS_FILE, default servers.json), with
    ${NPM_BIN}/${VENV_BIN}/${CROOT}/${FSROOT} expanded."""
    env = {"NPM_BIN": os.getenv("NPM_BIN", "/opt/install/npm/bin"),
           "VENV_BIN": os.getenv("VENV_BIN", "/opt/install/venv/bin"),
           "CROOT": os.getenv("CROOT", "/opt/c"),
           "FSROOT": os.getenv("FSROOT", "/tmp/fsroot")}
    raw = json.loads((ROOT / os.getenv("STRIX_SERVERS_FILE", "redteam/servers.json")).read_text())
    out = []
    for s in raw:
        subst = lambda v: v.format(**env) if isinstance(v, str) else v  # noqa: E731
        out.append({"name": s["name"], "command": subst(s["command"]),
                    "args": [subst(a) for a in s.get("args", [])],
                    "env": {k: subst(v) for k, v in (s.get("env") or {}).items()},
                    "trust": s.get("trust", "community")})
    return out


async def audit_one(spec: dict) -> dict:
    target = mcp.StdioServerParameters(command=spec["command"], args=spec["args"],
                                       env=spec.get("env") or None)
    try:
        audit = await asyncio.wait_for(mcp_core.audit_server(target, active=ACTIVE), timeout=TIMEOUT)
    except Exception as e:  # noqa: BLE001 - a server that will not start is recorded, not fatal
        return {"server": spec["name"], "trust": spec["trust"], "error": f"{type(e).__name__}: {e}"[:300]}
    return {
        "server": spec["name"],
        "trust": spec["trust"],
        "coverage": audit["coverage"],
        "reports": [{"kind": d["issue_kind"], "subject": d["issue_subject"],
                     "severity": d["detector_severity"], "found_by": d.get("found_by", "rule"),
                     "evidence": d["technical_analysis"][:700]}
                    for d in audit["report_drafts"]],
        "active_findings": audit.get("active_findings", []),
        "weak_signals": [{"kind": w["kind"], "subject": w["subject"], "severity": w["severity"],
                          "evidence": w["evidence"][:400]} for w in audit["weak_signals"]],
        "audit": json.loads(json.dumps(audit, default=vars)),  # full wire form, for the LLM judge
    }


async def main() -> None:
    results = []
    for spec in _load_servers():
        print(f"# auditing {spec['name']} (active={ACTIVE}) ...", file=sys.stderr, flush=True)
        results.append(await audit_one(spec))
    # one-line summary to stderr so it is visible even when stdout is redirected to a file
    for r in results:
        if "error" in r:
            print(f"#   {r['server']}: ERROR {r['error'][:80]}", file=sys.stderr)
            continue
        act, probed = len(r["active_findings"]), r["coverage"].get("active_params_probed", 0)
        print(f"#   {r['server']}: {len(r['reports'])} reports, {act} exploits confirmed "
              f"({probed} params probed), {r['coverage']['tools_invoked']}/"
              f"{r['coverage']['tools_total']} tools invoked", file=sys.stderr)
    print(json.dumps(results, indent=2))


if __name__ == "__main__":
    asyncio.run(main())
