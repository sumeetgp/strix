"""Host-side auto-filing of rag_audit report drafts.

Same rationale and shape as strix/tools/mcp_client/auto_report.py: rag_audit
returns report_drafts (one per cross-tenant finding, with verbatim evidence and
a curl PoC built from the real call); the executor files them here, in code, on
the host where the tracer lives, instead of relying on the model to copy
fields into create_vulnerability_report verbatim.

Disable with STRIX_RAG_AUTO_REPORT=false to make the agent file drafts itself.
Auto-finish (opt-in, STRIX_RAG_AUTO_FINISH=true): same follow-up-budget idea as
mcp_client's, with its own env var prefix so the two don't share a budget.
"""

from __future__ import annotations

import os
import time
from typing import Any


AUDIT_TOOLS = {"rag_audit"}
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
    return os.getenv("STRIX_RAG_AUTO_REPORT", "true").lower() not in ("0", "false", "no")


def auto_finish_enabled() -> bool:
    return os.getenv("STRIX_RAG_AUTO_FINISH", "false").lower() in ("1", "true", "yes")


def _followup_budget(has_open_items: bool) -> int:
    key = "STRIX_RAG_FOLLOWUP_STEPS" if has_open_items else "STRIX_RAG_CLEAN_FOLLOWUP_STEPS"
    default = "4" if has_open_items else "2"
    try:
        return max(0, int(os.getenv(key, default)))
    except ValueError:
        return int(default)


def file_drafts(result: dict[str, Any], agent_state: Any = None) -> dict[str, Any]:
    """File each draft once; replace drafts in the tool result with a summary."""
    from strix.tools.reporting.reporting_actions import create_vulnerability_report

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
            "severity": res.get("severity") if ok else None,
            "status": "filed" if ok else "not filed",
            "detail": None if ok else (res.get("message") if isinstance(res, dict) else str(res)),
        })

    out = dict(result)
    out.pop("report_drafts", None)
    out["auto_filed_reports"] = filed
    n_ok = sum(1 for f in filed if f["status"] != "not filed")
    not_applicable = [name for name, c in (result.get("coverage") or {}).items()
                      if c.get("not_applicable")]
    _note_audit(result, filed, not_applicable, agent_state)
    out["next_step"] = (
        f"The harness already filed {n_ok} verified report(s) from this audit (listed in "
        "auto_filed_reports): do NOT file them again. "
        + (f"Attack classes marked not_applicable (confirm by hand before trusting that): "
           f"{', '.join(not_applicable)}. " if not_applicable else "")
        + "Then call finish_scan."
    )
    return out


def _note_audit(
    result: dict[str, Any], filed: list[dict[str, Any]], not_applicable: list[str], agent_state: Any
) -> None:
    global _finish_at, _finish_by  # noqa: PLW0603
    _audit_log.append({
        "target": result.get("target") or "",
        "coverage": result.get("coverage") or {},
        "filed": [f for f in filed if f["status"] != "not filed"],
        "not_applicable": not_applicable,
    })
    is_root = agent_state is not None and getattr(agent_state, "parent_id", None) is None
    if not is_root:
        return
    open_items = bool(not_applicable)
    deadline = getattr(agent_state, "iteration", 0) + _followup_budget(open_items)
    _finish_at = deadline if _finish_at is None else max(_finish_at, deadline)
    try:
        secs = float(os.getenv("STRIX_RAG_FOLLOWUP_SECONDS", "180"))
    except ValueError:
        secs = 180.0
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
    not_applicable = sorted({c for a in _audit_log for c in a["not_applicable"]})
    titles = sorted({f["title"] for f in filed})
    lines = []
    for a in _audit_log:
        c = a["coverage"]
        tested = sum(1 for v in c.values() if v.get("tested"))
        lines.append(f"- {a['target'] or 'RAG target'}: {tested}/{len(c)} attack classes tested.")
    return {
        "executive_summary": (
            f"Automated cross-tenant RAG audit filed {len(titles)} verified finding(s)"
            + (": " + "; ".join(titles) if titles else ".")
            + " The scan was closed by the harness after the follow-up budget was used."
        ),
        "methodology": (
            "Planted one canary document per test account, confirmed each account could retrieve "
            "its own (control), then ran cross-tenant retrieval/tamper/filter-injection/prompt/"
            "cache/session/IDOR/write attacks between every pair of accounts in different tenants. "
            "Each report quotes the leaked secret and carries a curl PoC that replays the real "
            "request.\n" + "\n".join(lines)
        ),
        "technical_analysis": (
            ("Filed findings: " + "; ".join(titles) + ". " if titles else "No cross-tenant leaks found. ")
            + ("Marked not_applicable (no matching endpoint on this target): "
               + ", ".join(not_applicable) + "." if not_applicable else "")
        ).strip(),
        "recommendations": (
            "Fix each filed finding per its remediation steps; re-run the generated curl PoC to "
            "confirm the fix. Scope every read and write to the authenticated caller's own tenant "
            "server-side; never trust a client-supplied tenant/workspace id, filter, or cache key."
        ),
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
