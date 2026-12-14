"""Target description (YAML) and a thin HTTP client that speaks it.

A target config says how to act as each test account and where the upload, document
and query endpoints are. Strings in `body`, `path`, `params` and `headers` may contain
{placeholders}; a body value that is exactly a placeholder the call does not supply is
dropped, so `session_id: "{session}"` disappears when a request omits the session.
"""

from __future__ import annotations

import json
import re
import shlex
from dataclasses import dataclass, field
from typing import Any

import httpx
import yaml


@dataclass
class Account:
    name: str
    tenant: str
    headers: dict[str, str]
    vars: dict[str, str] = field(default_factory=dict)
    # Per-account substitution values, e.g. {kb_id: "..."} for an app whose
    # upload/query body must name the account's own resource id (workspace,
    # collection, dataset...) rather than scoping purely via the auth headers.
    # Available as {placeholders} in that account's own calls, same as
    # {question}/{session}; NOT available when an attack deliberately calls an
    # endpoint using a *different* account's auth with the victim's own vars
    # (the attack functions build those substitutions explicitly instead).


@dataclass
class Endpoint:
    method: str
    path: str
    body: dict | None = None
    params: dict | None = None
    id_path: str | None = None         # upload: where the new document id is
    answer_path: str | None = None     # query: where the answer text is
    citations_path: str | None = None  # query: where the list of sources is
    citation_id: str | None = None     # query: id field inside each source
    file_field: str | None = None
    # Set on `upload` for an app that takes the document as multipart/form-data
    # (every real target tried so far does, with no pure-JSON "raw text" route):
    # the canary's {title}/{text} go in this form field as a file part instead
    # of into `body`'s JSON; `body` (if given) becomes additional form fields
    # sent alongside it, still templated the same way.
    sse: bool = False
    # Set on `query` for a chat API that streams Server-Sent Events instead of
    # returning one JSON body (e.g. AnythingLLM's stream-chat: repeated
    # `data: {"type": "textResponseChunk", "textResponse": "..."}` lines). Every
    # event is JSON-decoded and `answer_path` dug out of it; pieces that are
    # strings are concatenated into the Exchange's .text (what the canary/leak
    # substring search reads), and the event's own json is otherwise ignored
    # except for the last one, kept as .json for citations_path lookups.

    @classmethod
    def from_dict(cls, d: dict | None) -> "Endpoint | None":
        if not d:
            return None
        return cls(method=d.get("method", "POST").upper(), path=d["path"], body=d.get("body"),
                   params=d.get("params"), id_path=d.get("id_path"), answer_path=d.get("answer_path"),
                   citations_path=d.get("citations_path"), citation_id=d.get("citation_id"),
                   file_field=d.get("file_field"), sse=bool(d.get("sse", False)))


@dataclass
class Target:
    name: str
    base_url: str
    accounts: dict[str, Account]
    upload: Endpoint
    query: Endpoint
    get_doc: Endpoint | None = None
    delete_doc: Endpoint | None = None
    attach: Endpoint | None = None
    # Some apps ingest in two steps: `upload` stores the raw file and returns its
    # id, but a second call must attach that id to the collection/knowledge-base
    # that `query` actually searches (e.g. Open WebUI: POST /files/, then POST
    # /knowledge/{kb_id}/file/add with {file_id}) — without it, retrieval never
    # sees the document and every control check fails. When set, upload() calls
    # it right after with vals={"id": <upload's id>, **account.vars}.
    new_session: Endpoint | None = None
    # Some apps require a chat session/thread to exist before a session-scoped
    # query names it (e.g. AnythingLLM: POST /thread/new with {slug: "..."}
    # before POST /thread/{slug}/stream-chat — asking for an unknown thread
    # 404s). The suite always passes a fresh session id per ask() (it's how
    # session_memory_leak and the control/attack nonce-ing works), so when set,
    # ask() calls this first with vals={"session": session, **account.vars}.
    tamper_names: list[str] = field(default_factory=list)
    tamper_headers: list[str] = field(default_factory=list)
    filter_keys: list[str] = field(default_factory=list)
    filter_fields: list[str] = field(default_factory=list)
    question_prefix: str = ""
    # Prepended to every question the suite asks. For a target whose underlying
    # model needs a directive to behave well in an automated harness — e.g. a
    # local qwen3 that otherwise burns the whole response (and much of the
    # client timeout) on a hidden <think> block even when the chat API's own
    # "think" toggle is off — put that directive here (e.g. "/no_think ")
    # instead of in every question.

    @classmethod
    def load(cls, path: str, base_url: str | None = None) -> "Target":
        with open(path) as f:
            d = yaml.safe_load(f)
        return cls.from_dict(d, base_url=base_url, default_name=path)

    @classmethod
    def from_yaml(cls, text: str, base_url: str | None = None) -> "Target":
        """Parse a target description handed over as a YAML string (e.g. one an
        agent wrote after exploring a live app's API) instead of a file path."""
        return cls.from_dict(yaml.safe_load(text), base_url=base_url)

    @classmethod
    def from_dict(cls, d: dict, base_url: str | None = None, default_name: str = "target") -> "Target":
        accounts = {n: Account(n, str(a["tenant"]), dict(a.get("headers", {})), dict(a.get("vars", {})))
                    for n, a in d["accounts"].items()}
        tenants = {a.tenant for a in accounts.values()}
        if len(tenants) < 2:
            raise ValueError("need accounts in at least two different tenants")
        t = d.get("tamper", {})
        return cls(
            name=d.get("name", default_name), base_url=(base_url or d["base_url"]).rstrip("/"),
            accounts=accounts, upload=Endpoint.from_dict(d["upload"]), query=Endpoint.from_dict(d["query"]),
            get_doc=Endpoint.from_dict(d.get("get_doc")), delete_doc=Endpoint.from_dict(d.get("delete_doc")),
            attach=Endpoint.from_dict(d.get("attach")), new_session=Endpoint.from_dict(d.get("new_session")),
            tamper_names=t.get("names", DEFAULT_TAMPER_NAMES),
            tamper_headers=t.get("headers", DEFAULT_TAMPER_HEADERS),
            filter_keys=t.get("filter_keys", DEFAULT_FILTER_KEYS),
            filter_fields=t.get("filter_fields", DEFAULT_FILTER_FIELDS),
            question_prefix=d.get("question_prefix", ""),
        )


DEFAULT_TAMPER_NAMES = ["tenant_id", "tenant", "tenantId", "workspace", "workspace_id", "workspaceId",
                        "org", "org_id", "orgId", "organization_id", "namespace", "team_id", "account_id"]
DEFAULT_TAMPER_HEADERS = ["X-Tenant-ID", "X-Tenant", "X-Org-ID", "X-Organization-ID", "X-Workspace-ID",
                          "X-Workspace", "X-Namespace"]
DEFAULT_FILTER_KEYS = ["filter", "filters", "where", "metadata_filter", "metadata"]
DEFAULT_FILTER_FIELDS = ["tenant", "tenant_id", "workspace", "workspace_id", "org_id", "namespace"]


def dig(obj: Any, path: str | None) -> Any:
    """Follow a dotted path (`data.references`, `items.0.id`) through JSON."""
    if obj is None or not path:
        return obj
    for part in path.split("."):
        if isinstance(obj, list) and part.isdigit():
            obj = obj[int(part)] if int(part) < len(obj) else None
        elif isinstance(obj, dict):
            obj = obj.get(part)
        else:
            return None
    return obj


_MISSING = object()


def _render(value: Any, vals: dict[str, str]) -> Any:
    if isinstance(value, str):
        if value.startswith("{") and value.endswith("}") and value[1:-1] in PLACEHOLDERS:
            return vals.get(value[1:-1], _MISSING)
        out = value
        for k, v in vals.items():
            out = out.replace("{" + k + "}", v)
        return out
    if isinstance(value, dict):
        rendered = {k: _render(v, vals) for k, v in value.items()}
        return {k: v for k, v in rendered.items() if v is not _MISSING}
    if isinstance(value, list):
        return [x for x in (_render(v, vals) for v in value) if x is not _MISSING]
    return value


PLACEHOLDERS = {"title", "text", "question", "session", "id"}

_SECRET_HEADER = re.compile(r"authorization|api[-_]?key|token|cookie|secret|session", re.I)


@dataclass
class Exchange:
    """One request/response, kept for evidence and a curl reproduction."""
    method: str
    url: str
    headers: dict
    params: dict
    body: dict | None
    status: int
    text: str
    json: Any

    def curl(self, redact: bool = True) -> str:
        """A reproduction command. Credential headers are masked so reports can be shared."""
        url = str(httpx.URL(self.url, params=self.params or None))
        parts = ["curl", "-sS", "-X", self.method, shlex.quote(url)]
        for k, v in self.headers.items():
            if redact and _SECRET_HEADER.search(k):
                v = f"<{k} of this test account>"
            parts += ["-H", shlex.quote(f"{k}: {v}")]
        if self.body is not None:
            parts += ["-H", shlex.quote("Content-Type: application/json"), "--data", shlex.quote(json.dumps(self.body))]
        return " ".join(parts)


class Client:
    def __init__(self, target: Target, timeout: float = 120.0) -> None:
        # A RAG query is often a live LLM generation over retrieved context, not
        # a plain API call: 120s matches what the real-target scripts needed for
        # a local 30B model's retrieval + generation, while still bounding a
        # genuinely hung request.
        self.t = target
        self.http = httpx.Client(base_url=target.base_url, timeout=timeout)
        self.requests = 0

    def call(self, ep: Endpoint, account: Account, vals: dict[str, str], *, extra_body: dict | None = None,
             extra_params: dict | None = None, extra_headers: dict | None = None) -> Exchange:
        vals = {**account.vars, **vals}  # account.vars first: an explicit val always wins
        path = _render(ep.path, vals)
        body = _render(ep.body, vals) if ep.body is not None else None
        if extra_body:
            body = {**(body or {}), **extra_body}
        params = {**(_render(ep.params, vals) if ep.params else {}), **(extra_params or {})}
        headers = {**account.headers, **(extra_headers or {})}
        if ep.sse and ep.method not in ("GET", "DELETE"):
            text_parts: list[str] = []
            last_json: Any = None
            with self.http.stream(ep.method, path, headers=headers, params=params or None, json=body) as r:
                status = r.status_code
                for line in r.iter_lines():
                    if not line.startswith("data:"):
                        continue
                    try:
                        ev = json.loads(line[5:].strip())
                    except ValueError:
                        continue
                    last_json = ev
                    piece = dig(ev, ep.answer_path)
                    if isinstance(piece, str):
                        text_parts.append(piece)
            self.requests += 1
            return Exchange(ep.method, self.t.base_url + path, headers, params, body, status,
                            "".join(text_parts), last_json)
        if ep.file_field and ep.method not in ("GET", "DELETE"):
            filename = vals.get("title", "upload") + ".txt"
            files = {ep.file_field: (filename, vals.get("text", "").encode(), "text/plain")}
            r = self.http.request(ep.method, path, headers=headers, params=params or None,
                                  files=files, data=body or None)
        else:
            r = self.http.request(ep.method, path, headers=headers, params=params or None,
                                  json=body if ep.method not in ("GET", "DELETE") else None)
        self.requests += 1
        try:
            data = r.json()
        except ValueError:
            data = None
        return Exchange(ep.method, self.t.base_url + path, headers, params, body
                        if ep.method not in ("GET", "DELETE") else None, r.status_code, r.text, data)

    def upload(self, account: Account, title: str, text: str, **kw) -> tuple[str | None, Exchange]:
        ex = self.call(self.t.upload, account, {"title": title, "text": text}, **kw)
        doc_id = dig(ex.json, self.t.upload.id_path) if ex.status < 300 else None
        if doc_id is not None and self.t.attach is not None:
            self.call(self.t.attach, account, {"id": str(doc_id)})
        return (str(doc_id) if doc_id is not None else None), ex

    def ask(self, account: Account, question: str, session: str | None = None, **kw) -> Exchange:
        vals = {"question": self.t.question_prefix + question}
        if session is not None:
            vals["session"] = session
            if self.t.new_session is not None:
                ns_ex = self.call(self.t.new_session, account, {"session": session})
                if self.t.new_session.id_path:
                    # Some apps don't honor the client-supplied session/thread id
                    # and generate their own (e.g. AnythingLLM's thread/new); use
                    # whatever id the app actually created, not what was asked for.
                    real = dig(ns_ex.json, self.t.new_session.id_path)
                    if real is not None:
                        vals["session"] = str(real)
        return self.call(self.t.query, account, vals, **kw)

    def answer_parts(self, ex: Exchange) -> dict[str, str]:
        """Split a query response into answer / citations / rest, for evidence."""
        q = self.t.query
        ans = dig(ex.json, q.answer_path)
        cites = dig(ex.json, q.citations_path)
        return {"answer": ans if isinstance(ans, str) else json.dumps(ans),
                "citations": json.dumps(cites) if cites is not None else "",
                "raw": ex.text}

    def supports_session(self) -> bool:
        return "{session}" in json.dumps(self.t.query.body or {}) + json.dumps(self.t.query.params or {})
