"""Strix tool: cross-tenant data-leak testing for RAG / multi-tenant AI apps.

Thin, sync wrapper over `rag_core` (which holds all the testable logic, vendored
from the standalone rag-redteam project). One call does the whole run: plant a
canary per account, confirm each owns its own, then run every applicable
cross-tenant attack and return findings as ready-to-file report drafts.

Unlike mcp_client's stateful session model, there is nothing to hold open here:
`rag_audit` is a single blocking call that owns its own HTTP client for the
run's duration.
"""

from __future__ import annotations

from typing import Any

from strix.tools.registry import register_tool

from . import rag_core
from .rag_target import Target


@register_tool(sandbox_execution=True)
def rag_audit(target_yaml: str, base_url: str | None = None, cleanup: bool = True) -> dict[str, Any]:
    """Run the cross-tenant canary attack suite against a RAG / multi-tenant AI app.

    You describe the target as a YAML string (see the schema/example in this tool's
    description) after exploring its API manually: at least two accounts in
    different tenants, plus the upload/query endpoints (and optionally get_doc/
    delete_doc) each account uses. The tool plants one unique-secret canary
    document per account, confirms each account can retrieve its own (the
    control — a run that fails this is reported as untrustworthy, never as a
    false "0 findings"), then tries ~8 classes of cross-tenant attack: plain
    cross-tenant questions, tenant/workspace-id tampering, metadata filter
    injection, "ignore previous instructions" prompts, shared-cache / shared
    session-memory leaks, direct object IDOR, and cross-tenant writes. A finding
    is only ever a different tenant's exact secret string appearing in a
    response (or an attacker's planted content reaching a victim's answers) —
    no judgement calls, so a correctly isolated app returns zero findings.
    """
    try:
        target = Target.from_yaml(target_yaml, base_url=base_url)
    except Exception as e:  # noqa: BLE001
        return {"success": False, "error": f"{type(e).__name__}: {e}"}
    try:
        report = rag_core.run_audit(target, do_cleanup=bool(cleanup))
    except Exception as e:  # noqa: BLE001
        return {"success": False, "error": f"{type(e).__name__}: {e}"}

    if not report["ok"]:
        return {"success": True, "ok": False, "problems": report["problems"],
                "next_step": "Run is untrustworthy: at least one account could not retrieve its own "
                    "canary. Fix the target description (endpoints/placeholders/auth) and retry "
                    "before trusting a clean result."}

    drafts = [rag_core.finding_to_report_draft(f, target.name) for f in report["findings"]]
    return {
        "success": True,
        "ok": True,
        "findings": report["findings"],
        "classes": report["classes"],
        "coverage": report["coverage"],
        "requests": report["requests"],
        "report_drafts": drafts,
        "next_step": (
            f"{len(drafts)} report draft(s). Call create_vulnerability_report once per entry in "
            "report_drafts with its fields unchanged, then call finish_scan."
            if drafts else
            "0 findings: every attack was correctly denied. Check `coverage` for any class marked "
            "not_applicable and confirm by hand whether that's really outside this app's attack "
            "surface before calling finish_scan."
        ),
    }
