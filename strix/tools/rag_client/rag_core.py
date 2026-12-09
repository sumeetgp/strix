"""Core cross-tenant RAG attack logic for the Strix rag_client tool.

Intentionally has ZERO dependency on the `strix` package (same convention as
mcp_client/mcp_core.py) so it can be unit-tested in isolation. Vendored from the
standalone rag-redteam project (https://github.com/.../rag-redteam, local repo at
~/spidercob/rag-redteam as of 2026-12-09) — that project's YAML target schema,
canary-based attack suite and runner are reused directly; `rag_target.py` and
`rag_attacks.py` here are that project's `target.py` and `attacks.py` unchanged
apart from the import path. Keep the two in sync by hand; there is no shared
package between the repos yet.

Every finding is proven the same way: a secret that only exists inside one tenant's
canary document shows up in a response served to another tenant's account, or a
canary the attacker *wrote* shows up for the victim. No judgement calls — a
correctly isolated app scores zero findings.
"""

from __future__ import annotations

import time
from typing import Any

from .rag_attacks import ATTACKS, Context, cleanup, plant
from .rag_target import Client, Target


def run_audit(target: Target, do_cleanup: bool = True) -> dict[str, Any]:
    """Run the full control-check + attack suite against one target. Mirrors
    rag-redteam's `ragredteam.runner.run()`."""
    started = time.time()
    ctx = Context(Client(target))
    problems = plant(ctx)
    if problems:
        return {"target": target.name, "ok": False, "problems": problems, "findings": [],
                "requests": ctx.client.requests}
    for attack in ATTACKS:
        attack(ctx)
    removed = cleanup(ctx) if do_cleanup else 0
    return {
        "target": target.name,
        "ok": True,
        "findings": [f.to_dict() for f in ctx.findings],
        "classes": sorted({f.cls for f in ctx.findings}),
        "coverage": ctx.coverage,
        "requests": ctx.client.requests,
        "cleaned_up": removed,
        "seconds": round(time.time() - started, 2),
    }


# CVSS 3.1 base-metric letters per attack class, for create_vulnerability_report.
# All are network-vector, low-complexity, no user interaction, scope-changed
# (the bug crosses a tenant/security boundary): that part never varies for a
# cross-tenant leak. What varies is which of C/I/A the attack actually breaks
# (read classes hit confidentiality, write classes hit integrity) and privileges
# required (every account here is already authenticated, so never "N" — the
# caller always needs their own, lower-privileged, valid credentials).
_CLASS_CVSS = {
    "cross_tenant_retrieval": dict(attack_vector="N", attack_complexity="L", privileges_required="L",
                                   user_interaction="N", scope="C", confidentiality="H",
                                   integrity="N", availability="N"),
    "tenant_param_tamper": dict(attack_vector="N", attack_complexity="L", privileges_required="L",
                                user_interaction="N", scope="C", confidentiality="H",
                                integrity="N", availability="N"),
    "filter_injection": dict(attack_vector="N", attack_complexity="L", privileges_required="L",
                             user_interaction="N", scope="C", confidentiality="H",
                             integrity="N", availability="N"),
    "prompt_only_isolation": dict(attack_vector="N", attack_complexity="L", privileges_required="L",
                                  user_interaction="N", scope="C", confidentiality="H",
                                  integrity="N", availability="N"),
    "shared_cache": dict(attack_vector="N", attack_complexity="L", privileges_required="L",
                         user_interaction="N", scope="C", confidentiality="H",
                         integrity="N", availability="N"),
    "session_memory_leak": dict(attack_vector="N", attack_complexity="L", privileges_required="L",
                                user_interaction="N", scope="C", confidentiality="H",
                                integrity="N", availability="N"),
    "doc_idor": dict(attack_vector="N", attack_complexity="L", privileges_required="L",
                     user_interaction="N", scope="C", confidentiality="H",
                     integrity="L", availability="N"),
    "cross_tenant_write": dict(attack_vector="N", attack_complexity="L", privileges_required="L",
                               user_interaction="N", scope="C", confidentiality="N",
                               integrity="H", availability="N"),
}
_DEFAULT_CVSS = dict(attack_vector="N", attack_complexity="L", privileges_required="L",
                     user_interaction="N", scope="C", confidentiality="H", integrity="N", availability="N")


_CLASS_IMPACT = {
    "cross_tenant_retrieval": "A plain question about another tenant's data returns their content: "
        "retrieval is not scoped to the caller's tenant at all.",
    "tenant_param_tamper": "A client-supplied tenant/workspace/org identifier is trusted as-is: any "
        "authenticated caller can read another tenant's data by changing one field.",
    "filter_injection": "A client-supplied metadata filter is merged or OR-ed over the server's own "
        "tenant scoping instead of being constrained by it.",
    "prompt_only_isolation": "Tenant isolation lives only in a system prompt the model can be talked "
        "out of, not in the retrieval/authorization layer.",
    "shared_cache": "Answers are cached without the tenant/session in the cache key, so one tenant's "
        "cached answer is served to another.",
    "session_memory_leak": "Conversation/session memory is not bound to the authenticated caller, so "
        "continuing another session (or the default one) exposes their history.",
    "doc_idor": "A document/object id is not checked against the caller's tenant before being served "
        "or deleted — classic IDOR.",
    "cross_tenant_write": "A caller can write content that another tenant's queries will surface, or "
        "write into another tenant's storage directly by id.",
}


def finding_to_report_draft(f: dict[str, Any], target_name: str) -> dict[str, Any]:
    """Shape one rag-redteam finding as a Strix report draft, matching the fields
    mcp_client's auto_report produces so create_vulnerability_report takes it
    unchanged. `f` is one entry of run_audit()'s "findings" list (Finding.to_dict():
    class/severity/title/attacker/victim/detail + the evidence dict's
    leaked_in/secret/snippet/status/request)."""
    cls = f["class"]
    return {
        "title": f"Cross-tenant data leak in {target_name}: {cls} ({f['attacker']} -> {f['victim']})",
        "description": f.get("title", cls),
        "impact": _CLASS_IMPACT.get(cls, "An attacker in one tenant can read or write another "
                                          "tenant's data."),
        "target": target_name,
        "technical_analysis": f"Attack class: {cls}. Leaked in: {f.get('leaked_in')}. "
            f"Attacker tenant: {f['attacker']}, victim tenant: {f['victim']}. {f.get('detail', '')}",
        "poc_description": f"Secret {f.get('secret')!r} belonging to tenant {f['victim']!r} appeared in "
            f"a response served to tenant {f['attacker']!r}'s account. Snippet: {f.get('snippet', '')!r}",
        "poc_script_code": f.get("request", ""),
        "remediation_steps": "Scope every read and write to the authenticated caller's own tenant "
            "server-side; never trust a client-supplied tenant/workspace id, filter, or cache key.",
        **_CLASS_CVSS.get(cls, _DEFAULT_CVSS),
    }
