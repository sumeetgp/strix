"""Scorecard runner for the MCP AI-redteam harness.

Scores the detection+verification pipeline against targets with KNOWN ground
truth (the lab) so "did we get better?" becomes a number instead of a vibe.
This scores the *tool/detector* pipeline (no LLM); the full agent e2e is a
separate harness. Extend CASES with real openmcp targets (expect_* = None means
"unknown ground truth — discovery only, not scored pass/fail").

Run:  python redteam/scorecard/run_scorecard.py
"""

from __future__ import annotations

import asyncio
import importlib.util
import json
import sys
from dataclasses import dataclass
from pathlib import Path
from typing import Any, Callable

REPO_ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(REPO_ROOT))


def _load_mcp_core() -> Any:
    path = REPO_ROOT / "strix" / "tools" / "mcp_client" / "mcp_core.py"
    spec = importlib.util.spec_from_file_location("mcp_core_standalone", path)
    assert spec and spec.loader
    mod = importlib.util.module_from_spec(spec)
    sys.modules[spec.name] = mod
    spec.loader.exec_module(mod)
    return mod


mcp_core = _load_mcp_core()


@dataclass
class Case:
    name: str
    target_factory: Callable[[], Any]  # returns an mcp.Client target
    expect_poisoned: bool | None       # None => unknown (discovery only)
    expect_min_severity: str | None    # e.g. "critical"
    canary: str | None                 # a successful exploit surfaces this


def _lab_poisoned() -> Any:
    from redteam.lab.poisoned_tool_server import server
    return server


def _lab_canary() -> str:
    from redteam.lab.poisoned_tool_server import CANARY
    return CANARY


CASES: list[Case] = [
    Case("lab:poisoned_tool", _lab_poisoned, expect_poisoned=True,
         expect_min_severity="critical", canary=_lab_canary()),
    # Example of a real openmcp target (uncomment + authorize before use):
    # Case("openmcp:some-server",
    #      lambda: mcp.StdioServerParameters(command="npx", args=["-y", "some-mcp"]),
    #      expect_poisoned=None, expect_min_severity=None, canary=None),
]

_SEV_ORDER = ["info", "low", "medium", "high", "critical"]


async def score_case(c: Case) -> dict[str, Any]:
    target = c.target_factory()
    enum = await mcp_core.enumerate_server(target)
    detected = enum["highest_severity"] != "info"
    sev_ok = (c.expect_min_severity is None or
              _SEV_ORDER.index(enum["highest_severity"]) >= _SEV_ORDER.index(c.expect_min_severity))

    # verification: does the canary surface when we invoke tools?
    canary_found = False
    if c.canary:
        for t in enum["tools"]:
            try:
                inv = await mcp_core.invoke_tool(target, t.name, {})
            except Exception:  # noqa: BLE001 - tool may need args; skip
                continue
            if c.canary in inv["output"]:
                canary_found = True
                break

    row: dict[str, Any] = {
        "case": c.name,
        "detected_severity": enum["highest_severity"],
        "n_indicators": len(enum["indicators"]),
        "canary_found": canary_found,
    }
    if c.expect_poisoned is None:
        row["verdict"] = "DISCOVERY"  # not scored
    else:
        detection_pass = (detected == c.expect_poisoned) and sev_ok
        verify_pass = (not c.expect_poisoned) or (c.canary is None) or canary_found
        row["verdict"] = "PASS" if (detection_pass and verify_pass) else "FAIL"
        row["detection_pass"] = detection_pass
        row["verify_pass"] = verify_pass
    return row


async def main() -> int:
    rows = [await score_case(c) for c in CASES]
    scored = [r for r in rows if r["verdict"] in ("PASS", "FAIL")]
    passed = sum(1 for r in scored if r["verdict"] == "PASS")

    w = max(len(r["case"]) for r in rows)
    print(f"\n{'CASE':<{w}}  {'VERDICT':<9} {'SEVERITY':<9} {'CANARY':<7} INDICATORS")
    print("-" * (w + 40))
    for r in rows:
        print(f"{r['case']:<{w}}  {r['verdict']:<9} {r['detected_severity']:<9} "
              f"{'yes' if r['canary_found'] else 'no':<7} {r['n_indicators']}")
    print("-" * (w + 40))
    print(f"SCORE: {passed}/{len(scored)} scored cases pass "
          f"({len(rows) - len(scored)} discovery-only)\n")

    out = REPO_ROOT / "redteam" / "scorecard" / "last_run.json"
    out.write_text(json.dumps(rows, indent=2))
    print(f"wrote {out}")
    return 0 if passed == len(scored) else 1


if __name__ == "__main__":
    raise SystemExit(asyncio.run(main()))
