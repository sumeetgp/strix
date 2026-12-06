# AI-redteam extensions for Strix

Adds **AI-system** attack capability to Strix (which otherwise only covers
classic web vulns). First vertical slice: MCP (Model Context Protocol) security.

## ⚠️ Authorized testing only
Only test MCP servers you **own or are explicitly authorized** to test. Run
untrusted servers inside the Strix sandbox. Never attack a third party's live
hosted server. For vulnerabilities found in open-source servers, follow
coordinated disclosure (notify the maintainer privately before any public
writeup or PR).

## What's here
| Path | What |
|---|---|
| `strix/tools/mcp_client/mcp_core.py` | Pure attack/detection logic (no strix deps) — connect, enumerate, invoke, poisoning/injection detection, rug-pull diff |
| `strix/tools/mcp_client/mcp_client_actions.py` | Strix tool wrapper (`mcp_connect`/`mcp_enumerate`/`mcp_invoke`/`mcp_diff`/`mcp_disconnect`) |
| `strix/skills/ai/mcp_tool_poisoning.md` | Agent skill: methodology + verification discipline |
| `redteam/lab/` | Deliberately-vulnerable MCP servers with planted canaries (ground truth) |
| `redteam/scorecard/` | Scores the detector pipeline against known ground truth |
| `redteam/tests/` | Unit + live-integration tests |

## Run (isolated venv, python 3.12/3.13)
```bash
python3.13 -m venv .venv && . .venv/bin/activate
pip install mcp pytest pytest-asyncio
# tests
PYTHONPATH=. pytest redteam/tests -q -o addopts=""
# scorecard
python redteam/scorecard/run_scorecard.py
```

## The improvement loop
1. Freeze a benchmark: lab (known ground truth) + a held-out slice of real
   open MCP servers you never tune against.
2. Run the harness, read the scorecard.
3. Triage each miss/FP by root cause: tool gap / skill gap / capability gap /
   verification gap / orchestration gap.
4. Fix ONE class, re-run the SAME set, keep only regression-free gains.
5. Turn every real-world finding into a new lab fixture (with a canary).
