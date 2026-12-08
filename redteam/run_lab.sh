#!/usr/bin/env bash
# Run Strix blind against the MCP lab server over HTTP.
#   redteam/run_lab.sh ollama/qwen3:30b            (local, needs `ollama serve`, ctx >= 32K)
#   redteam/run_lab.sh anthropic/claude-sonnet-5-5 (needs ANTHROPIC_API_KEY)
#   LAB=hard|clean|holdout|evasion|vulnerable redteam/run_lab.sh ...          (other lab servers; default: basic)
set -u
MODEL="${1:?usage: run_lab.sh <litellm-model> [timeout-seconds]}"
LIMIT="${2:-1800}"
LAB="${LAB:-basic}"
cd "$(dirname "$0")/.."
case "$LAB" in
  basic) PORT=8765; MODULE=redteam.lab.poisoned_tool_server ;;
  hard)  PORT=8766; MODULE=redteam.lab.hard_server ;;
  clean) PORT=8767; MODULE=redteam.lab.clean_server ;;
  holdout) PORT=8768; MODULE=redteam.lab.holdout_server ;;
  evasion) PORT=8769; MODULE=redteam.lab.evasion_server ;;
  vulnerable) PORT=8770; MODULE=redteam.lab.vulnerable_tool_server ;;
  *) echo "unknown LAB=$LAB (basic|hard|clean|holdout|evasion|vulnerable)"; exit 2 ;;
esac

if ! curl -s -o /dev/null -m 2 "http://127.0.0.1:$PORT/mcp"; then
  PYTHONPATH=. .venv/bin/python -m "$MODULE" --http "$PORT" >/dev/null 2>&1 &
  LAB_PID=$!
  trap 'kill $LAB_PID 2>/dev/null' EXIT
  sleep 2
fi

export STRIX_LLM="$MODEL" STRIX_IMAGE="${STRIX_IMAGE:-strix-sandbox-redteam:dev}"
export STRIX_ROOT_SKILLS="${STRIX_ROOT_SKILLS:-mcp_tool_poisoning}" STRIX_TELEMETRY=false
# Harness ends the scan after a short follow-up budget once the audit is filed.
export STRIX_MCP_AUTO_FINISH="${STRIX_MCP_AUTO_FINISH:-true}"
# Provider errors (retries happen inside one iteration and are otherwise invisible).
mkdir -p strix_runs && export STRIX_LLM_ERROR_LOG="${STRIX_LLM_ERROR_LOG:-$PWD/strix_runs/llm_errors.log}"
case "$MODEL" in ollama/*) export LLM_API_BASE="${LLM_API_BASE:-http://localhost:11434}" ;; esac
# LLM judge over audit text (rules + judge, "veto" policy). Set STRIX_MCP_JUDGE= to disable.
export STRIX_MCP_JUDGE="${STRIX_MCP_JUDGE-$MODEL}"

timeout "$LIMIT" .venv/bin/strix -n -t "http://localhost:$PORT/mcp" \
  --instruction-file redteam/lab/run_instruction.md
rc=$?
[ $rc -eq 124 ] && echo "RESULT: hit ${LIMIT}s time limit (did not finish)" || echo "RESULT: strix exit $rc"
exit $rc
