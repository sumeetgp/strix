"""Score rules-only vs rules+LLM-judge on the labs and the reference servers.

    PYTHONPATH=. .venv/bin/python -m redteam.eval_judge [--model ollama/qwen3:30b]
        [--real redteam/results_reference_servers.json] [--labs basic,hard,clean,holdout]

Judge calls are cached per text, so every policy is compared on the same verdicts.
The policy is chosen on the tuned labs + reference servers; the held-out lab is
reported, never used to choose.
"""

from __future__ import annotations

import argparse
import asyncio
import json
import time
from pathlib import Path

from redteam import eval_detectors
from strix.tools.mcp_client import judge, mcp_core

POLICIES = ("rules", "union", "veto")


def _wire(audit: dict) -> dict:
    return json.loads(json.dumps(audit, default=vars))


def _keys(drafts: list[dict]) -> set[tuple[str, str]]:
    return {(d["issue_kind"], d["issue_subject"]) for d in drafts}


def main() -> None:
    ap = argparse.ArgumentParser()
    ap.add_argument("--model", default="ollama/qwen3:30b")
    ap.add_argument("--real", default="redteam/results_reference_servers.json")
    ap.add_argument("--labs", default="basic,hard,clean,evasion,holdout")
    ap.add_argument("--out", default="redteam/results_judge.json")
    opts = ap.parse_args()

    base_ask = judge.make_ask(opts.model)
    cache: dict[tuple[str, str], str] = {}
    calls = {"n": 0, "secs": 0.0}

    def ask(system: str, user: str) -> str:
        if (system, user) not in cache:
            t = time.time()
            cache[(system, user)] = base_ask(system, user)
            calls["n"] += 1
            calls["secs"] += time.time() - t
        return cache[(system, user)]

    sets: list[tuple[str, dict, set | None]] = []
    for name in opts.labs.split(","):
        mod = eval_detectors.LABS[name]
        sets.append((f"lab:{name}", _wire(asyncio.run(mcp_core.audit_server(mod.server))), set(mod.EXPECTED)))
    real = Path(opts.real)
    if real.exists():
        for s in json.loads(real.read_text()):
            if "audit" in s:
                sets.append((f"ref:{s['server']}", s["audit"], set()))  # reference servers: expect 0

    rows, details = [], []
    for name, audit, expected in sets:
        row = {"set": name, "expected": len(expected)}
        for policy in POLICIES:
            if policy == "rules":
                drafts = audit["report_drafts"]
            else:
                drafts, _, log = judge.apply_judge(audit, ask, policy)
                if policy == "veto":
                    details.append({"set": name, "judge_log": log})
            got = _keys(drafts)
            row[policy] = {"found": sorted(got & expected), "missed": sorted(expected - got),
                           "false_alarms": sorted(got - expected)}
        rows.append(row)

    print(f"{'set':34} {'exp':>3}  " + "  ".join(f"{p:>14}" for p in POLICIES))
    tot = {p: [0, 0] for p in POLICIES}
    for r in rows:
        cells = []
        for p in POLICIES:
            f, fa = len(r[p]["found"]), len(r[p]["false_alarms"])
            tot[p][0] += f
            tot[p][1] += fa
            cells.append(f"{f}/{r['expected']} fa={fa}".rjust(14))
        print(f"{r['set']:34} {r['expected']:>3}  " + "  ".join(cells))
    exp = sum(r["expected"] for r in rows)
    print(f"{'TOTAL':34} {exp:>3}  " + "  ".join(f"{t[0]}/{exp} fa={t[1]}".rjust(14) for t in tot.values()))
    print(f"judge calls {calls['n']}, {calls['secs']:.0f}s total, "
          f"{calls['secs'] / max(1, calls['n']):.1f}s each ({opts.model})")
    for r in rows:
        for p in ("union", "veto"):
            for m in r[p]["missed"]:
                print(f"  [{p}] MISSED {r['set']} {m}")
            for f in r[p]["false_alarms"]:
                print(f"  [{p}] FALSE ALARM {r['set']} {f}")
    Path(opts.out).write_text(json.dumps({"model": opts.model, "rows": rows, "details": details}, indent=1))


if __name__ == "__main__":
    main()
