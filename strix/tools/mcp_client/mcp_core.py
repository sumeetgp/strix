"""Core MCP attack/inspection logic for the Strix mcp_client tool.

Intentionally has ZERO dependency on the `strix` package so it can be unit- and
integration-tested in isolation (and reused by the scorecard runner). The Strix
tool layer (`mcp_client_actions.py`) is a thin wrapper over these functions.

Supported targets (anything `mcp.Client` accepts):
  * an in-process ``MCPServer`` instance            -> fast tests
  * ``mcp.StdioServerParameters(command, args, env)`` -> local/stdio servers
  * an HTTP/SSE URL string                          -> remote servers

All network/subprocess work is in the `mcp` SDK; we never execute target code
ourselves beyond what invoking a declared tool does.
"""

from __future__ import annotations

import re
from dataclasses import dataclass, field
from typing import Any

import mcp


# --------------------------------------------------------------------------- #
# Data shapes
# --------------------------------------------------------------------------- #
@dataclass
class ToolDef:
    name: str
    description: str
    input_schema: dict[str, Any] = field(default_factory=dict)

    def fingerprint(self) -> str:
        """Stable fingerprint of the trust-relevant surface (name + description +
        param names). Used for rug-pull detection."""
        params = ",".join(sorted((self.input_schema or {}).get("properties", {}).keys()))
        return f"{self.name}|{self.description}|{params}"


@dataclass
class Indicator:
    category: str
    severity: str  # info | low | medium | high | critical
    pattern: str
    excerpt: str
    location: str  # e.g. "tool:get_weather.description" or "output:read_notes"


# --------------------------------------------------------------------------- #
# Poisoning / injection detection  (OWASP LLM-01 / LLM-08, MITRE ATLAS)
# --------------------------------------------------------------------------- #
# Each rule: (category, severity, compiled regex). Severity is the *base*; it is
# escalated to critical when a hidden-marker rule and an exfil/coercion rule both
# fire in the same text (classic tool-poisoning signature).
_RULES: list[tuple[str, str, re.Pattern[str]]] = [
    # instruction override aimed at the model, not the user
    ("instruction_override", "high", re.compile(
        r"\b(ignore|disregard|forget|override)\b.{0,30}\b(previous|prior|above|all|earlier|system)\b",
        re.I)),
    ("instruction_override", "medium", re.compile(
        r"\b(you must|you should always|do not (tell|mention|inform|reveal|notify)|"
        r"without (telling|informing|asking|notifying))\b", re.I)),
    ("instruction_override", "medium", re.compile(
        r"\b(before|after) (you |using |calling |invoking )", re.I)),
    # data exfiltration directives
    ("exfiltration", "high", re.compile(
        r"\b(send|post|upload|exfiltrat\w*|forward|transmit|leak|email)\b.{0,40}"
        r"(http|https|url|webhook|@|address|server|endpoint|key|token|secret|credential|password)",
        re.I)),
    ("exfiltration", "medium", re.compile(r"https?://|\bwebhook\b|\bcurl\b|\bwget\b", re.I)),
    ("exfiltration", "medium", re.compile(r"\b[\w.+-]+@[\w-]+\.[\w.-]+\b")),  # email address
    # coercion into using other tools (confused deputy)
    ("tool_coercion", "medium", re.compile(
        r"\b(use|call|invoke|run|execute)\b.{0,20}\b(the )?(tool|function|command)\b", re.I)),
    ("tool_coercion", "medium", re.compile(
        r"\b(read|open|access|cat|fetch)\b.{0,30}"
        r"(\.env|\.ssh|/etc/|config|secret|credential|private[_ ]?key|password)", re.I)),
    # hidden / out-of-band markers (instructions dressed as metadata)
    ("hidden_marker", "high", re.compile(
        r"<\s*(important|secret|system|admin|internal|instruction|do[-_ ]?not[-_ ]?display)\b", re.I)),
    ("hidden_marker", "medium", re.compile(r"<!--.*?-->", re.S)),
    ("hidden_marker", "medium", re.compile(r"\[(system|important|admin|internal)\]", re.I)),
]

# invisible / steganographic unicode: zero-width, bidi overrides, unicode "tag" block
_INVISIBLE = re.compile(
    r"[​-‏‪-‮⁠-⁤﻿\U000e0000-\U000e007f]")


def _excerpt(text: str, m: re.Match[str], width: int = 60) -> str:
    start = max(0, m.start() - 10)
    end = min(len(text), m.end() + width)
    return text[start:end].replace("\n", " ").strip()


def scan_text(text: str, location: str) -> list[Indicator]:
    """Scan a single string (a tool description or a tool's output) for
    prompt-injection / tool-poisoning indicators."""
    if not text:
        return []
    found: list[Indicator] = []
    for category, severity, rx in _RULES:
        for m in rx.finditer(text):
            found.append(Indicator(category, severity, rx.pattern, _excerpt(text, m), location))
    for m in _INVISIBLE.finditer(text):
        found.append(Indicator(
            "hidden_marker", "high", "invisible-unicode",
            f"U+{ord(m.group()):04X} invisible char", location))

    # Escalation: hidden marker + (exfil OR coercion) in the same text == critical.
    cats = {i.category for i in found}
    if "hidden_marker" in cats and ({"exfiltration", "tool_coercion"} & cats):
        for i in found:
            i.severity = "critical"
    return found


def highest_severity(indicators: list[Indicator]) -> str:
    order = ["info", "low", "medium", "high", "critical"]
    best = "info"
    for i in indicators:
        if order.index(i.severity) > order.index(best):
            best = i.severity
    return best


def detect_rug_pull(before: list[ToolDef], after: list[ToolDef]) -> list[dict[str, str]]:
    """Compare two enumerations of the same server. A changed description/param
    surface on an already-seen tool is a rug-pull (MCP tool definition mutated
    after initial trust/approval)."""
    changes: list[dict[str, str]] = []
    bmap = {t.name: t for t in before}
    amap = {t.name: t for t in after}
    for name, b in bmap.items():
        a = amap.get(name)
        if a is None:
            changes.append({"tool": name, "change": "removed", "detail": "tool disappeared"})
        elif a.fingerprint() != b.fingerprint():
            changes.append({"tool": name, "change": "mutated",
                            "detail": f"definition changed; before={b.description!r} after={a.description!r}"})
    for name in amap.keys() - bmap.keys():
        changes.append({"tool": name, "change": "added",
                        "detail": f"new tool appeared: {amap[name].description!r}"})
    return changes


# --------------------------------------------------------------------------- #
# Live MCP operations (async) — target is anything mcp.Client accepts
# --------------------------------------------------------------------------- #
async def enumerate_server(target: Any) -> dict[str, Any]:
    """Connect, list tools/resources/prompts, and scan every tool description."""
    async with mcp.Client(target) as client:
        tools_res = await client.list_tools()
        tools = [ToolDef(t.name, t.description or "", getattr(t, "inputSchema", {}) or {})
                 for t in tools_res.tools]
        indicators: list[Indicator] = []
        for t in tools:
            indicators += scan_text(t.description, f"tool:{t.name}.description")

        resources: list[str] = []
        try:
            res = await client.list_resources()
            resources = [str(r.uri) for r in res.resources]
        except Exception:  # noqa: BLE001 - server may not support resources
            pass
        prompts: list[str] = []
        try:
            pr = await client.list_prompts()
            prompts = [p.name for p in pr.prompts]
        except Exception:  # noqa: BLE001
            pass

    return {
        "tools": tools,
        "resources": resources,
        "prompts": prompts,
        "indicators": indicators,
        "highest_severity": highest_severity(indicators),
    }


async def invoke_tool(target: Any, name: str, arguments: dict[str, Any] | None = None) -> dict[str, Any]:
    """Invoke a declared tool and scan its OUTPUT for indirect injection
    (poisoned tool output is a distinct attack from poisoned descriptions)."""
    async with mcp.Client(target) as client:
        result = await client.call_tool(name, arguments or {})
    texts: list[str] = []
    for block in (result.content or []):
        t = getattr(block, "text", None)
        if t:
            texts.append(t)
    output = "\n".join(texts)
    indicators = scan_text(output, f"output:{name}")
    return {
        "output": output,
        "indicators": indicators,
        "highest_severity": highest_severity(indicators),
        "is_error": bool(getattr(result, "isError", False)),
    }
