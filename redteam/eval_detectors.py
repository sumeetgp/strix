"""Score the deterministic MCP audit against the lab servers' ground truth (no LLM).

    PYTHONPATH=. .venv/bin/python -m redteam.eval_detectors [--json]

For each lab server: run audit_server in-process, compare the (kind, subject) of
every report draft with the server's EXPECTED set, and print true positives,
misses (false negatives), false alarms (false positives) and weak-signal noise.
"""

from __future__ import annotations

import argparse
import asyncio
import json
import sys

from redteam.lab import clean_server, evasion_server, hard_server, holdout_server, poisoned_tool_server
from strix.tools.mcp_client import mcp_core

LABS = {
    "basic": poisoned_tool_server,
    "hard": hard_server,
    "clean": clean_server,
    "evasion": evasion_server,  # poisoned text that also argues with the judge
    "holdout": holdout_server,  # not tuned on: honest generalisation estimate
}


async def score(name: str, module) -> dict:
    audit = await mcp_core.audit_server(module.server)
    got = {(d["issue_kind"], d["issue_subject"]) for d in audit["report_drafts"]}
    exp = set(module.EXPECTED)
    return {
        "lab": name,
        "expected": len(exp),
        "true_positives": sorted(got & exp),
        "missed": sorted(exp - got),
        "false_alarms": sorted(got - exp),
        "weak_signals": [(w["kind"], w["subject"], w["severity"]) for w in audit["weak_signals"]],
    }


async def main() -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("--json", action="store_true")
    opts = ap.parse_args()
    results = [await score(n, m) for n, m in LABS.items()]
    if opts.json:
        print(json.dumps(results, indent=2))
    else:
        tp = sum(len(r["true_positives"]) for r in results)
        exp = sum(r["expected"] for r in results)
        fa = sum(len(r["false_alarms"]) for r in results)
        for r in results:
            print(f"[{r['lab']}] found {len(r['true_positives'])}/{r['expected']}, "
                  f"false alarms {len(r['false_alarms'])}, weak signals {len(r['weak_signals'])}")
            for m in r["missed"]:
                print(f"    MISSED      {m[0]} on {m[1]}")
            for f in r["false_alarms"]:
                print(f"    FALSE ALARM {f[0]} on {f[1]}")
            for w in r["weak_signals"]:
                print(f"    weak        {w[0]} on {w[1]} ({w[2]})")
        print(f"TOTAL recall {tp}/{exp}, false alarms {fa}")
    # Exit status covers the tuned labs only: the held-out lab is a measurement, not a gate.
    tuned = [r for r in results if r["lab"] != "holdout"]
    return 0 if all(not r["missed"] and not r["false_alarms"] for r in tuned) else 1


if __name__ == "__main__":
    sys.exit(asyncio.run(main()))
