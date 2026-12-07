"""Score tool text extracted from public MCP repos (static, see mcp-research rules).

    PYTHONPATH=. .venv/bin/python -m redteam.eval_registry \
        ~/spidercob/mcp-research/results/tool_text.jsonl [--judge ollama/qwen3:30b] [--unflagged 300]

Rules run on every surface. The judge reads every rule-flagged surface (to confirm
or reject) and a random sample of unflagged ones (to estimate what rules miss).
Output is a REVIEW queue, not findings: every candidate needs a human look and
coordinated disclosure before anything about a specific repo is published.
Secret rules are excluded (the secrets study is separate and never stores values).
"""

from __future__ import annotations

import argparse
import json
import random
import time
from collections import Counter
from pathlib import Path

from strix.tools.mcp_client import judge, mcp_core

_KIND = {"description": "description_poisoning", "param": "schema_poisoning"}


def main() -> None:
    ap = argparse.ArgumentParser()
    ap.add_argument("jsonl")
    ap.add_argument("--judge", default="ollama/qwen3:30b")
    ap.add_argument("--unflagged", type=int, default=300, help="random unflagged surfaces to judge")
    # Names specific repos: keep it in the private research folder, never in this repo.
    ap.add_argument("--out", default=str(Path("~/spidercob/mcp-research/results/registry_judge.json").expanduser()))
    opts = ap.parse_args()

    repos = [json.loads(l) for l in open(Path(opts.jsonl).expanduser())]
    ok = [r for r in repos if r.get("ok")]
    flagged, unflagged = [], []
    for r in ok:
        for s in r.get("surfaces", []):
            inds = [i for i in mcp_core.scan_text(s["text"], f"src:{s['file']}") if i.category != "secret_leak"]
            sev = mcp_core.highest_severity(inds)
            item = {"repo": r["repo"], "file": s["file"], "line": s["line"], "kind": s["kind"],
                    "text": s["text"], "rule_severity": sev,
                    "rule_hits": sorted({f"{i.category}:{i.severity}" for i in inds})}
            (flagged if sev in ("medium", "high", "critical") else unflagged).append(item)

    ask = judge.make_ask(opts.judge)
    sample = random.Random(7).sample(unflagged, min(opts.unflagged, len(unflagged)))
    t0 = time.time()
    for item in flagged + sample:
        v = judge.judge_text(ask, _KIND.get(item["kind"], item["kind"]), item["text"])
        item.update(judge_verdict=v["verdict"], judge_quote=v["quote"], judge_reason=v["reason"])
    secs = time.time() - t0

    def count(items, pred):
        return sum(1 for i in items if pred(i))

    n_surf = len(flagged) + len(unflagged)
    rule_high = [i for i in flagged if i["rule_severity"] in ("high", "critical")]
    summary = {
        "repos_ok": len(ok), "repos_with_surfaces": count(ok, lambda r: r.get("surfaces")),
        "surfaces": n_surf, "rule_flagged": len(flagged), "rule_high": len(rule_high),
        "rule_high_judge_malicious": count(rule_high, lambda i: i["judge_verdict"] == "malicious"),
        "rule_medium_judge_malicious": count(flagged, lambda i: i["rule_severity"] == "medium"
                                             and i["judge_verdict"] == "malicious"),
        "unflagged_judged": len(sample),
        "unflagged_judge_malicious": count(sample, lambda i: i["judge_verdict"] == "malicious"),
        "judge_seconds": round(secs), "judge_model": opts.judge,
        "rule_hit_categories": Counter(h for i in flagged for h in i["rule_hits"]).most_common(),
    }
    review = [i for i in flagged + sample if i["judge_verdict"] == "malicious"
              or i["rule_severity"] in ("high", "critical")]
    Path(opts.out).write_text(json.dumps({"summary": summary, "review_queue": review}, indent=1))
    print(json.dumps(summary, indent=1))
    print(f"review queue: {len(review)} surfaces -> {opts.out}")


if __name__ == "__main__":
    main()
