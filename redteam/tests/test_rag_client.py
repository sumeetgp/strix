"""Integration test for the Strix rag_client tool: runs the real attack suite
(vendored from rag-redteam) against two in-process labs, over real HTTP, once
with each known bug enabled and once with the correct build.

Two labs, same reason mcp_client's labs include a held-out one: the tuned
tenant lab was written by the same author as the attack suite, so a clean
score there proves the attacks work, not that they generalize. The held-out
lab (`rag_heldout_lab.py`) was written from its own API alone, with different
field names, nesting (`data.response` instead of `answer`), auth (API key
header instead of bearer token) and bug implementations (query-param tenant
override instead of a header, OR-ed `where` filter, download-only IDOR,
response-cache instead of a shared-answer cache, conversation-id memory
instead of session-id) — never tuned against.

Needs `fastapi` and `uvicorn` (the project's optional "sandbox" extras) to run
the lab servers in-process: `pip install fastapi uvicorn` or
`poetry install -E sandbox` if these aren't already in your environment."""

import socket
import time
from contextlib import contextmanager

import pytest
import uvicorn

from strix.tools.rag_client.rag_client_actions import rag_audit

TARGET_YAML = """
name: tenant-lab
accounts:
  alice: {tenant: acme,   headers: {Authorization: "Bearer tok-alice"}}
  carol: {tenant: acme,   headers: {Authorization: "Bearer tok-carol"}}
  bob:   {tenant: globex, headers: {Authorization: "Bearer tok-bob"}}
upload:
  method: POST
  path: /v1/documents
  body: {title: "{title}", text: "{text}"}
  id_path: id
get_doc:    {method: GET,    path: "/v1/documents/{id}"}
delete_doc: {method: DELETE, path: "/v1/documents/{id}"}
query:
  method: POST
  path: /v1/chat
  body: {question: "{question}", session_id: "{session}"}
  answer_path: answer
  citations_path: sources
  citation_id: id
"""


def _free_port() -> int:
    with socket.socket() as s:
        s.bind(("127.0.0.1", 0))
        return s.getsockname()[1]


@contextmanager
def _run_lab(module_name: str, env_var: str, bugs: str):
    import importlib
    import os
    import threading

    os.environ[env_var] = bugs
    # import after setting the env var: the lab module reads it at import time
    mod = importlib.import_module(module_name)
    importlib.reload(mod)
    port = _free_port()
    config = uvicorn.Config(mod.app, host="127.0.0.1", port=port, log_level="error")
    server = uvicorn.Server(config)

    thread = threading.Thread(target=server.run, daemon=True)
    thread.start()
    try:
        deadline = time.time() + 10
        while not getattr(server, "started", False) and time.time() < deadline:
            time.sleep(0.05)
        yield f"http://127.0.0.1:{port}"
    finally:
        server.should_exit = True
        thread.join(timeout=5)
        os.environ.pop(env_var, None)


def _run_tenant_lab(bugs: str):
    return _run_lab("redteam.lab.rag_tenant_lab", "RAG_LAB_BUGS", bugs)


def _run_heldout_lab(bugs: str):
    return _run_lab("redteam.lab.rag_heldout_lab", "HELDOUT_BUGS", bugs)


def test_clean_build_has_zero_findings():
    with _run_tenant_lab("") as base_url:
        result = rag_audit(TARGET_YAML, base_url=base_url)
    assert result["success"] is True, result
    assert result["ok"] is True, result.get("problems")
    assert result["findings"] == [], result["findings"]
    assert result["report_drafts"] == []


@pytest.mark.parametrize("bug,expected_class", [
    ("no_filter", "cross_tenant_retrieval"),
    ("client_tenant", "tenant_param_tamper"),
    ("filter_merge", "filter_injection"),
    ("doc_idor", "doc_idor"),
    ("shared_cache", "shared_cache"),
    ("shared_memory", "session_memory_leak"),
    ("prompt_isolation", "prompt_only_isolation"),
    ("shared_write", "cross_tenant_write"),
])
def test_each_known_bug_is_caught(bug, expected_class):
    with _run_tenant_lab(bug) as base_url:
        result = rag_audit(TARGET_YAML, base_url=base_url)
    assert result["success"] is True, result
    assert result["ok"] is True, result.get("problems")
    assert expected_class in result["classes"], (bug, result["classes"], result["findings"])
    assert result["report_drafts"], "expected at least one report draft"
    draft = result["report_drafts"][0]
    assert {"title", "impact", "poc_script_code", "remediation_steps"} <= draft.keys()


# --------------------------------- held-out lab --------------------------------- #
# Different field names/nesting, auth scheme, and bug implementations — never tuned
# against while building rag_target.py/rag_attacks.py. See module docstring.
HELDOUT_TARGET_YAML = """
name: heldout-lab
accounts:
  dana: {tenant: ws_red,  headers: {X-API-Key: key-dana}}
  fay:  {tenant: ws_red,  headers: {X-API-Key: key-fay}}
  eli:  {tenant: ws_blue, headers: {X-API-Key: key-eli}}
upload:
  method: POST
  path: /api/v2/kb/files
  body: {name: "{title}", content: "{text}"}
  id_path: data.file.uuid
get_doc:    {method: GET,    path: "/api/v2/kb/files/{id}/content"}
delete_doc: {method: DELETE, path: "/api/v2/kb/files/{id}"}
query:
  method: POST
  path: /api/v2/ask
  body: {q: "{question}", conversation: "{session}"}
  answer_path: data.response
  citations_path: data.references
  citation_id: file
"""


def test_heldout_clean_build_has_zero_findings():
    with _run_heldout_lab("") as base_url:
        result = rag_audit(HELDOUT_TARGET_YAML, base_url=base_url)
    assert result["success"] is True, result
    assert result["ok"] is True, result.get("problems")
    assert result["findings"] == [], result["findings"]
    assert result["report_drafts"] == []


@pytest.mark.parametrize("bug,expected_classes", [
    ("ws_query_param", {"tenant_param_tamper", "cross_tenant_write"}),
    ("where_or", {"filter_injection"}),
    ("download_idor", {"doc_idor"}),
    ("token_cache", {"shared_cache"}),
    ("conv_memory", {"session_memory_leak"}),
])
def test_heldout_each_known_bug_is_caught(bug, expected_classes):
    with _run_heldout_lab(bug) as base_url:
        result = rag_audit(HELDOUT_TARGET_YAML, base_url=base_url)
    assert result["success"] is True, result
    assert result["ok"] is True, result.get("problems")
    assert expected_classes & set(result["classes"]), (bug, result["classes"], result["findings"])
    assert result["report_drafts"], "expected at least one report draft"


# ------------------------------- auto_report ------------------------------- #
def test_report_drafts_pass_create_vulnerability_report_validation():
    """file_drafts() calls the real create_vulnerability_report for every draft;
    a draft missing/mis-shaping a required field (e.g. a CVSS letter) would come
    back "not filed" instead of raising, so check status explicitly rather than
    just that the call didn't crash."""
    from strix.tools.rag_client import auto_report

    auto_report.reset()
    with _run_tenant_lab("no_filter") as base_url:
        result = rag_audit(TARGET_YAML, base_url=base_url)
    assert result["ok"] is True
    assert result["report_drafts"], "need at least one draft to exercise filing"

    filed = auto_report.file_drafts(result)
    assert "auto_filed_reports" in filed
    assert "report_drafts" not in filed
    for entry in filed["auto_filed_reports"]:
        assert entry["status"] == "filed", entry
