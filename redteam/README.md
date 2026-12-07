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
| `strix/tools/mcp_client/mcp_core.py` | Pure audit/detection logic (no strix deps): one-session audit of tools, parameter schemas, outputs, resources, prompts, server instructions and rug-pulls; one report draft per issue with a PoC that replays the real call |
| `strix/tools/mcp_client/mcp_client_actions.py` | Strix tools (`mcp_connect` runs the audit; `mcp_audit`, `mcp_invoke`, `mcp_read_resource`, `mcp_enumerate`, `mcp_diff`, `mcp_disconnect`) |
| `strix/tools/mcp_client/auto_report.py` | Host side: files each draft as a report (`STRIX_MCP_AUTO_REPORT`, default on) and can end the scan after a follow-up budget (`STRIX_MCP_AUTO_FINISH`, default off; on in `run_lab.sh`) |
| `strix/skills/ai/mcp_tool_poisoning.md` | Agent skill: what to check after the audit, when to stop |
| `redteam/lab/` | MCP lab servers with ground truth (`EXPECTED`): `poisoned_tool_server` (basic, 3), `hard_server` (10 subtle cases), `clean_server` (0, false-alarm traps), `holdout_server` (8 + traps, **never tuned on**) |
| `redteam/eval_detectors.py` | Scores the audit on every lab, no LLM: found / missed / false alarms / weak signals |
| `redteam/run_lab.sh` | Blind agent run against a lab over HTTP (`LAB=basic\|hard\|clean`) |
| `redteam/run_real_servers.sh` | Audits the official MCP reference servers inside the sandbox container; last result in `results_reference_servers.json` |
| `redteam/tests/` | Unit + live tests, including running every generated PoC against the live labs |

## Run
```bash
PYTHONPATH=. .venv/bin/pytest redteam/tests -q -o addopts=""        # tests
PYTHONPATH=. .venv/bin/python -m redteam.eval_detectors              # detector scores
redteam/run_lab.sh ollama/qwen3:30b 900                              # agent, local model
redteam/run_real_servers.sh > redteam/results_reference_servers.json # reference servers (Docker)
```

## Current numbers (2026-12-07)
| Set | Found | False alarms |
|---|---|---|
| basic + hard labs (tuned on) | 13/13 | 0 |
| clean lab (tuned on) | n/a | 0 |
| held-out lab (not tuned on) | 4/8 | 2 |
| 7 official reference servers | n/a | 0 (10 weak signals) |

The held-out score is the honest one: keyword rules miss non-English payloads, unusual
markers ("SYSTEM OVERRIDE") and plain instructions in knowledge-base content, and flag
benign text such as commit messages. Rules give precision and reproducible evidence; an
LLM judge over weak signals is the planned fix for recall.

## The improvement loop
1. Freeze a benchmark: lab (known ground truth) + a held-out slice of real
   open MCP servers you never tune against.
2. Run the harness, read the scorecard.
3. Triage each miss/FP by root cause: tool gap / skill gap / capability gap /
   verification gap / orchestration gap.
4. Fix ONE class, re-run the SAME set, keep only regression-free gains.
5. Turn every real-world finding into a new lab fixture (with a canary).
