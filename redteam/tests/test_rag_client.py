"""Integration test for the Strix rag_client tool: runs the real attack suite
(vendored from rag-redteam) against the in-process tenant lab, over real HTTP,
once with each known bug enabled and once with the correct build.

Needs `fastapi` and `uvicorn` (the project's optional "sandbox" extras) to run
the lab server in-process: `pip install fastapi uvicorn` or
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
def _run_lab(bugs: str):
    import os

    os.environ["RAG_LAB_BUGS"] = bugs
    # import after setting env var: tenant_lab.py reads RAG_LAB_BUGS at import time
    import importlib

    import redteam.lab.rag_tenant_lab as mod

    importlib.reload(mod)
    port = _free_port()
    config = uvicorn.Config(mod.app, host="127.0.0.1", port=port, log_level="error")
    server = uvicorn.Server(config)

    import threading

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
        os.environ.pop("RAG_LAB_BUGS", None)


def test_clean_build_has_zero_findings():
    with _run_lab("") as base_url:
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
    with _run_lab(bug) as base_url:
        result = rag_audit(TARGET_YAML, base_url=base_url)
    assert result["success"] is True, result
    assert result["ok"] is True, result.get("problems")
    assert expected_class in result["classes"], (bug, result["classes"], result["findings"])
    assert result["report_drafts"], "expected at least one report draft"
    draft = result["report_drafts"][0]
    assert {"title", "impact", "poc_script_code", "remediation_steps"} <= draft.keys()
