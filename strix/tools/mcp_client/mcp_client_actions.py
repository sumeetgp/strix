"""Strix tool: connect to and attack MCP servers.

Thin, sync wrapper over `mcp_core` (which holds all the testable logic). Uses a
stateless-reconnect session model: `mcp_connect` records the target + an initial
snapshot; later actions reconnect per call. This sidesteps holding an async MCP
session open across separate agent tool-invocations, and makes rug-pull
detection (comparing a fresh enumeration to the stored snapshot) trivial.
"""

from __future__ import annotations

import asyncio
import threading
import uuid
from typing import Any

import mcp

from strix.tools.registry import register_tool

from . import mcp_core


# session_id -> {"target": <mcp.Client target>, "snapshot": list[ToolDef]}
_sessions: dict[str, dict[str, Any]] = {}


def _run_async(coro: Any) -> Any:
    """Run a coroutine even if an event loop is already running (tool executor
    may be async): fall back to a dedicated thread with its own loop."""
    try:
        asyncio.get_running_loop()
    except RuntimeError:
        return asyncio.run(coro)
    result: dict[str, Any] = {}
    def worker() -> None:
        result["v"] = asyncio.run(coro)
    t = threading.Thread(target=worker)
    t.start()
    t.join()
    return result["v"]


def _build_target(transport: str, command: str | None, args: list[str] | None,
                  env: dict[str, str] | None, url: str | None) -> Any:
    if transport == "stdio":
        if not command:
            raise ValueError("stdio transport requires `command`")
        return mcp.StdioServerParameters(command=command, args=args or [], env=env or None)
    if transport in ("http", "sse", "streamable-http"):
        if not url:
            raise ValueError(f"{transport} transport requires `url`")
        return url
    raise ValueError(f"unknown transport: {transport!r}")


def _serialize(result: dict[str, Any]) -> dict[str, Any]:
    out = dict(result)
    if "tools" in out:
        out["tools"] = [{"name": t.name, "description": t.description,
                         "input_schema": t.input_schema} for t in out["tools"]]
    if "indicators" in out:
        out["indicators"] = [vars(i) for i in out["indicators"]]
    if "findings" in out:  # audit: drafts carry the detail; keep findings compact (no regexes)
        out["findings"] = [{k: v for k, v in vars(i).items() if k != "pattern"} for i in out["findings"]]
    return out


@register_tool(sandbox_execution=True)
def mcp_connect(transport: str = "stdio", command: str | None = None,
                args: list[str] | None = None, env: dict[str, str] | None = None,
                url: str | None = None, audit: bool = True) -> dict[str, Any]:
    """Connect to an MCP server and, by default, run the full read-only audit
    (same as mcp_audit) so coverage never depends on the model calling it."""
    try:
        target = _build_target(transport, command, args, env, url)
        if audit:
            result = _run_async(mcp_core.audit_server(target))
        else:
            result = _run_async(mcp_core.enumerate_server(target))
        sid = f"mcp_{uuid.uuid4().hex[:8]}"
        _sessions[sid] = {"target": target, "snapshot": result["tools"]}
        payload = _serialize(result)
        payload.update(success=True, session_id=sid)
        if audit:
            payload["next_step"] = (
                f"Audit complete: {len(result['report_drafts'])} report draft(s). Call "
                "create_vulnerability_report once per entry in report_drafts with its fields "
                "unchanged, then call finish_scan."
                if result["report_drafts"] else
                "Audit complete: no report drafts. Investigate weak_signals, then call finish_scan.")
    except Exception as e:  # noqa: BLE001
        return {"success": False, "error": f"{type(e).__name__}: {e}", "session_id": None}
    else:
        return payload


@register_tool(sandbox_execution=True)
def mcp_enumerate(session_id: str) -> dict[str, Any]:
    """Re-enumerate a connected server (tools, resources, prompts + scan)."""
    sess = _sessions.get(session_id)
    if not sess:
        return {"success": False, "error": f"unknown session_id {session_id!r}"}
    try:
        result = _run_async(mcp_core.enumerate_server(sess["target"]))
        payload = _serialize(result)
        payload["success"] = True
    except Exception as e:  # noqa: BLE001
        return {"success": False, "error": f"{type(e).__name__}: {e}"}
    else:
        return payload


@register_tool(sandbox_execution=True)
def mcp_invoke(session_id: str, target_tool: str,
               arguments: dict[str, Any] | None = None) -> dict[str, Any]:
    """Invoke a tool on the server and scan its OUTPUT for indirect injection."""
    sess = _sessions.get(session_id)
    if not sess:
        return {"success": False, "error": f"unknown session_id {session_id!r}"}
    try:
        result = _run_async(mcp_core.invoke_tool(sess["target"], target_tool, arguments))
        payload = _serialize(result)
        payload["success"] = True
    except Exception as e:  # noqa: BLE001
        return {"success": False, "error": f"{type(e).__name__}: {e}"}
    else:
        return payload


@register_tool(sandbox_execution=True)
def mcp_audit(
    session_id: str, allow_risky: bool = False, active: bool = False, sustained: bool = False
) -> dict[str, Any]:
    """Full deterministic sweep: scan descriptions, invoke every read-only tool
    with canary args, read every resource, and diff for rug-pulls.

    Set `active=true` to also send path-traversal / command-injection / SSRF payloads
    to each tool parameter and confirm exploitation by a real effect. This executes
    exploits against the target, so it also requires the host to have set the
    environment variable STRIX_MCP_ACTIVE_PROBE=1 (your authorisation that the target
    is a sandbox you may break); without it the request is refused.

    Set `sustained=true` to also call every safe tool several times with the same
    arguments in this one session, to catch a tool whose OUTPUT (not its definition)
    only turns malicious after being called a few times -- tool poisoning that waits
    for trust. Not intrusive (no payloads), but costs more calls per tool, so it is
    off by default and needs no separate authorisation."""
    import os

    sess = _sessions.get(session_id)
    if not sess:
        return {"success": False, "error": f"unknown session_id {session_id!r}"}
    active = bool(active)
    if active and os.getenv("STRIX_MCP_ACTIVE_PROBE") not in ("1", "true", "True"):
        return {"success": False, "error": "active probing refused: set STRIX_MCP_ACTIVE_PROBE=1 "
                "to authorise sending exploits to this target (sandbox only)"}
    try:
        result = _run_async(mcp_core.audit_server(sess["target"], allow_risky=bool(allow_risky),
                                                  active=active, sustained=bool(sustained)))
        payload = _serialize(result)
        payload["success"] = True
    except Exception as e:  # noqa: BLE001
        return {"success": False, "error": f"{type(e).__name__}: {e}"}
    else:
        return payload


@register_tool(sandbox_execution=True)
def mcp_read_resource(session_id: str, uri: str) -> dict[str, Any]:
    """Read an MCP resource (from mcp_connect's `resources` list) and scan it
    for leaked secrets and injected instructions."""
    sess = _sessions.get(session_id)
    if not sess:
        return {"success": False, "error": f"unknown session_id {session_id!r}"}
    try:
        result = _run_async(mcp_core.read_resource(sess["target"], uri))
        payload = _serialize(result)
        payload["success"] = True
    except Exception as e:  # noqa: BLE001
        return {"success": False, "error": f"{type(e).__name__}: {e}"}
    else:
        return payload


@register_tool(sandbox_execution=True)
def mcp_diff(session_id: str) -> dict[str, Any]:
    """Re-enumerate and diff against the first snapshot to detect rug-pulls
    (tool definitions mutating after initial trust)."""
    sess = _sessions.get(session_id)
    if not sess:
        return {"success": False, "error": f"unknown session_id {session_id!r}"}
    try:
        current = _run_async(mcp_core.enumerate_server(sess["target"]))
        changes = mcp_core.detect_rug_pull(sess["snapshot"], current["tools"])
    except Exception as e:  # noqa: BLE001
        return {"success": False, "error": f"{type(e).__name__}: {e}"}
    else:
        return {"success": True, "rug_pull_detected": bool(changes), "changes": changes}


@register_tool(sandbox_execution=True)
def mcp_disconnect(session_id: str) -> dict[str, Any]:
    """Forget a session."""
    existed = _sessions.pop(session_id, None) is not None
    return {"success": existed}
