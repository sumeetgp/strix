"""Host-side auto-filing of mcp_audit report drafts.

mcp_connect / mcp_audit run in the sandbox and return `report_drafts`: one fully
formed report per distinct issue, with verbatim evidence and a PoC built from
the real calls. Asking the model to copy those fields into
create_vulnerability_report proved unreliable with local models (drafts skipped,
merged, or fields swapped between drafts), so the executor files them here, in
code, on the host where the tracer lives. The model then only has to verify,
add context and finish.

Disable with STRIX_MCP_AUTO_REPORT=false to make the agent file drafts itself.

Auto-finish (opt-in, STRIX_MCP_AUTO_FINISH=true): once an audit has been filed,
the root agent gets a small follow-up budget of iterations (more when there are
weak signals or untested tools to look at). If it has not called finish_scan
when the budget runs out, the harness finishes the scan itself with a summary
built from the audit, so a model that loops or mangles the finish call still
ends with a complete, persisted result.
"""

from __future__ import annotations

import os
import time
from typing import Any


AUDIT_TOOLS = {"mcp_connect", "mcp_audit"}
_REPORT_FIELDS = (
    "title", "description", "impact", "target", "technical_analysis",
    "poc_description", "poc_script_code", "remediation_steps",
    "attack_vector", "attack_complexity", "privileges_required", "user_interaction",
    "scope", "confidentiality", "integrity", "availability", "endpoint", "method",
)
_filed_titles: set[str] = set()  # per process: re-running the audit must not re-file
_audit_log: list[dict[str, Any]] = []  # per process: what each audit covered and filed
_finish_at: int | None = None  # root-agent iteration at which the harness finishes
_finish_by: float | None = None  # ...or monotonic time, whichever comes first


def enabled() -> bool:
    return os.getenv("STRIX_MCP_AUTO_REPORT", "true").lower() not in ("0", "false", "no")


def auto_finish_enabled() -> bool:
    return os.getenv("STRIX_MCP_AUTO_FINISH", "false").lower() in ("1", "true", "yes")


def _followup_budget(has_open_items: bool) -> int:
    key = "STRIX_MCP_FOLLOWUP_STEPS" if has_open_items else "STRIX_MCP_CLEAN_FOLLOWUP_STEPS"
    default = "6" if has_open_items else "2"
    try:
        return max(0, int(os.getenv(key, default)))
    except ValueError:
        return int(default)


def _judge(result: dict[str, Any]) -> dict[str, Any]:
    """Optional LLM judge (STRIX_MCP_JUDGE=<litellm or ollama/ model>): adds findings the
    rules missed and demotes rule hits it judges benign (never secrets/rug-pulls/critical)."""
    model = os.getenv("STRIX_MCP_JUDGE", "").strip()
    if not model:
        return result
    from strix.tools.mcp_client import judge

    try:
        drafts, weak, _ = judge.apply_judge(result, judge.make_ask(model), "veto")
    except Exception as e:  # noqa: BLE001 - the judge is an add-on; rule findings still get filed
        return {**result, "judge_error": f"{type(e).__name__}: {e}"[:200]}
    return {**result, "report_drafts": drafts, "weak_signals": weak, "judged_by": model}


def file_drafts(result: dict[str, Any], agent_state: Any = None) -> dict[str, Any]:
    """File each draft once; replace drafts in the tool result with a summary."""
    from strix.tools.reporting.reporting_actions import create_vulnerability_report

    result = _judge(result)
    drafts = result.get("report_drafts") or []
    filed: list[dict[str, Any]] = []
    for draft in drafts:
        title = draft.get("title", "")
        if title in _filed_titles:
            filed.append({"title": title, "status": "already filed earlier in this scan"})
            continue
        res = create_vulnerability_report(**{k: draft[k] for k in _REPORT_FIELDS if k in draft},
                                          _skip_dedupe=True)
        ok = isinstance(res, dict) and res.get("success")
        if ok:
            _filed_titles.add(title)
        filed.append({
            "title": title,
            "severity": draft.get("detector_severity"),
            "status": "filed" if ok else "not filed",
            "detail": None if ok else (res.get("message") if isinstance(res, dict) else str(res)),
        })

    out = dict(result)
    out.pop("report_drafts", None)
    out["auto_filed_reports"] = filed
    n_ok = sum(1 for f in filed if f["status"] != "not filed")
    untested = (result.get("coverage") or {}).get("tools_skipped_risky", []) + \
               (result.get("coverage") or {}).get("tools_errored", [])
    _note_audit(result, filed, untested, agent_state)
    out["next_step"] = (
        f"The harness already filed {n_ok} verified report(s) from this audit (listed in "
        "auto_filed_reports): do NOT file them again. "
        + ("Investigate weak_signals and report only what you confirm. " if result.get("weak_signals") else "")
        + (f"Untested (skipped/errored) tools: {', '.join(untested)}; mention them in the summary. "
           if untested else "")
        + "Then call finish_scan."
    )
    return out


def _note_audit(
    result: dict[str, Any], filed: list[dict[str, Any]], untested: list[str], agent_state: Any
) -> None:
    global _finish_at, _finish_by  # noqa: PLW0603
    _audit_log.append({
        "target": result.get("target") or "",
        "coverage": result.get("coverage") or {},
        "filed": [f for f in filed if f["status"] != "not filed"],
        "weak_signals": result.get("weak_signals") or [],
        "untested": untested,
    })
    is_root = agent_state is not None and getattr(agent_state, "parent_id", None) is None
    if not is_root:
        return
    open_items = bool(result.get("weak_signals") or untested)
    deadline = getattr(agent_state, "iteration", 0) + _followup_budget(open_items)
    _finish_at = deadline if _finish_at is None else max(_finish_at, deadline)
    try:
        secs = float(os.getenv("STRIX_MCP_FOLLOWUP_SECONDS", "300"))
    except ValueError:
        secs = 300.0
    by = time.monotonic() + secs
    _finish_by = by if _finish_by is None else max(_finish_by, by)


def finish_due(agent_state: Any) -> bool:
    """True when the harness should finish the scan on the root agent's behalf."""
    if _finish_at is None or not auto_finish_enabled():
        return False
    if getattr(agent_state, "parent_id", None) is not None:
        return False
    return getattr(agent_state, "iteration", 0) >= _finish_at or (
        _finish_by is not None and time.monotonic() >= _finish_by)


def _summary() -> dict[str, str]:
    filed = [f for a in _audit_log for f in a["filed"]]
    weak = [w for a in _audit_log for w in a["weak_signals"]]
    untested = sorted({t for a in _audit_log for t in a["untested"]})
    titles = sorted({f["title"] for f in filed})
    lines = []
    for a in _audit_log:
        c = a["coverage"]
        lines.append(
            f"- {a['target'] or 'MCP server'}: {c.get('tools_invoked', '?')}/{c.get('tools_total', '?')} "
            f"tools invoked, {c.get('resources_read', '?')}/{c.get('resources_total', '?')} resources "
            f"read, rug-pull check {'done' if c.get('rug_pull_checked') else 'not done'}."
        )
    weak_titles = sorted({f"{w.get('kind')} on {w.get('subject')} ({w.get('severity')})" for w in weak})
    return {
        "executive_summary": (
            f"Automated MCP audit filed {len(titles)} verified finding(s)"
            + (": " + "; ".join(titles) if titles else ".")
            + " The scan was closed by the harness after the follow-up budget was used."
        ),
        "methodology": (
            "Enumerated tools, prompts and resources; invoked each non-destructive tool with "
            "schema-derived arguments; read every resource; re-enumerated to detect rug-pulls; "
            "ran poisoning, injection and secret-leak detectors on all live responses. Each "
            "report quotes verbatim server output and carries a PoC that replays the real call.\n"
            + "\n".join(lines)
        ),
        "technical_analysis": (
            ("Filed findings: " + "; ".join(titles) + ". " if titles else "No high-severity findings. ")
            + ("Unconfirmed weak signals: " + "; ".join(weak_titles) + ". " if weak_titles else "")
            + ("Not tested (risky or errored): " + ", ".join(untested) + "." if untested else "")
        ).strip(),
        "recommendations": (
            "Fix each filed finding per its remediation steps; re-run the generated PoC scripts to "
            "confirm the fix. "
            + ("Review the untested tools manually or re-run with allow_risky in an isolated "
               "environment. " if untested else "")
        ).strip(),
    }


def auto_finish(agent_state: Any) -> dict[str, Any]:
    """Finish the scan through the normal finish_scan path, with a harness-written summary."""
    global _finish_at, _finish_by  # noqa: PLW0603
    from strix.tools.finish.finish_actions import finish_scan

    res = finish_scan(agent_state=agent_state, **_summary())
    if isinstance(res, dict) and res.get("scan_completed"):
        _finish_at = _finish_by = None
    return res


def reset() -> None:
    """Forget filed titles and audits (tests; a new scan in the same process)."""
    global _finish_at, _finish_by  # noqa: PLW0603
    _filed_titles.clear()
    _audit_log.clear()
    _finish_at = _finish_by = None
