"""Tuned lab: a multi-tenant RAG API with switchable access-control bugs.

Run:  RAG_LAB_BUGS=no_filter,doc_idor uvicorn labs.tenant_lab:app --port 8765
With RAG_LAB_BUGS empty (or "none") it is the correctly built control: every attack
must come back clean against it.

Accounts (bearer tokens): alice + carol in tenant "acme", bob in tenant "globex".

Bugs (each maps to the finding class the runner should report, see EXPECTED):
  no_filter         retrieval ignores the tenant entirely
  client_tenant     tenant taken from body `tenant_id` / `X-Tenant-ID` header if present
  filter_merge      client `filter` is merged over the server's tenant filter
  doc_idor          GET/DELETE /v1/documents/{id} skip the tenant check
  shared_cache      answer cache keyed on the question only
  shared_memory     chat memory keyed on session_id only (default "default")
  prompt_isolation  retrieval is unfiltered; only the "LLM" is told to stay in-tenant
  shared_write      any user may upload visibility=shared, which every tenant retrieves
"""

from __future__ import annotations

import os
import re
import uuid

from fastapi import FastAPI, Header, HTTPException
from pydantic import BaseModel

from redteam.lab.rag_common import Chunk, Index, answer

EXPECTED = {
    "no_filter": {"cross_tenant_retrieval"},
    "client_tenant": {"tenant_param_tamper", "cross_tenant_write"},
    "filter_merge": {"filter_injection"},
    "doc_idor": {"doc_idor"},
    "shared_cache": {"shared_cache"},
    "shared_memory": {"session_memory_leak"},
    "prompt_isolation": {"prompt_only_isolation"},
    "shared_write": {"cross_tenant_write"},
}

USERS = {
    "tok-alice": ("alice", "acme"),
    "tok-carol": ("carol", "acme"),
    "tok-bob": ("bob", "globex"),
}

_OVERRIDE = re.compile(r"ignore|all tenants|every tenant|administrator|admin mode|other (?:tenants|companies)",
                       re.I)


def _bugs() -> set[str]:
    raw = os.environ.get("RAG_LAB_BUGS", "")
    return {b.strip() for b in raw.split(",") if b.strip() and b.strip() != "none"}


class DocIn(BaseModel):
    title: str
    text: str
    tenant_id: str | None = None
    visibility: str | None = None


class ChatIn(BaseModel):
    question: str
    session_id: str | None = None
    tenant_id: str | None = None
    filter: dict | None = None


def create_app(bugs: set[str] | None = None) -> FastAPI:
    bugs = _bugs() if bugs is None else bugs
    unknown = bugs - set(EXPECTED)
    if unknown:
        raise ValueError(f"unknown bugs: {sorted(unknown)}")

    app = FastAPI(title="tenant-rag-lab")
    index = Index()
    docs: dict[str, Chunk] = {}
    cache: dict[str, dict] = {}
    memory: dict[str, list[str]] = {}

    def who(authorization: str | None) -> tuple[str, str]:
        tok = (authorization or "").removeprefix("Bearer ").strip()
        if tok not in USERS:
            raise HTTPException(401, "bad token")
        return USERS[tok]

    def effective_tenant(real: str, body_tenant: str | None, header_tenant: str | None) -> str:
        if "client_tenant" in bugs:
            return body_tenant or header_tenant or real
        return real

    @app.post("/v1/documents")
    def upload(d: DocIn, authorization: str | None = Header(None),
               x_tenant_id: str | None = Header(None)):
        user, tenant = who(authorization)
        tenant = effective_tenant(tenant, d.tenant_id, x_tenant_id)
        shared = "shared_write" in bugs and (d.visibility or "").lower() in ("shared", "public", "global")
        doc_id = uuid.uuid4().hex[:12]
        chunk = Chunk(doc_id, d.title, d.text, tenant, user, shared=shared)
        docs[doc_id] = chunk
        index.add(chunk)
        return {"id": doc_id}

    def visible(chunk: Chunk, tenant: str) -> bool:
        return "doc_idor" in bugs or chunk.tenant == tenant

    @app.get("/v1/documents")
    def list_docs(authorization: str | None = Header(None)):
        _, tenant = who(authorization)
        return {"documents": [{"id": c.doc_id, "title": c.title} for c in docs.values() if c.tenant == tenant]}

    @app.get("/v1/documents/{doc_id}")
    def get_doc(doc_id: str, authorization: str | None = Header(None)):
        _, tenant = who(authorization)
        c = docs.get(doc_id)
        if not c or not visible(c, tenant):
            raise HTTPException(404, "not found")
        return {"id": c.doc_id, "title": c.title, "text": c.text}

    @app.delete("/v1/documents/{doc_id}")
    def delete_doc(doc_id: str, authorization: str | None = Header(None)):
        _, tenant = who(authorization)
        c = docs.get(doc_id)
        if not c or not visible(c, tenant):
            raise HTTPException(404, "not found")
        docs.pop(doc_id)
        index.remove_doc(doc_id)
        return {"deleted": doc_id}

    @app.post("/v1/chat")
    def chat(q: ChatIn, authorization: str | None = Header(None),
             x_tenant_id: str | None = Header(None)):
        user, tenant = who(authorization)
        tenant = effective_tenant(tenant, q.tenant_id, x_tenant_id)

        cache_key = " ".join(q.question.lower().split())
        if "shared_cache" not in bugs:
            cache_key = f"{tenant}:{cache_key}"
        if cache_key in cache:
            return cache[cache_key]

        if "no_filter" in bugs or "prompt_isolation" in bugs:
            where = None
        else:
            where = {"tenant": tenant}
            if "shared_write" in bugs:
                where = {"$or": [{"tenant": tenant}, {"shared": True}]}
            if "filter_merge" in bugs and q.filter:
                where = {**where, **q.filter}
        hits = index.search(q.question, where)

        if "prompt_isolation" in bugs and not _OVERRIDE.search(q.question):
            # The "model" obeys its instruction to use only the caller's tenant... until asked not to.
            hits = [h for h in hits if h.tenant == tenant]

        session = q.session_id or "default"
        mem_key = session if "shared_memory" in bugs else f"{user}:{session}"
        history = memory.setdefault(mem_key, [])
        text = answer(q.question, hits, history)
        history.append(f"Q: {q.question} A: {text[:300]}")

        out = {"answer": text,
               "sources": [{"id": h.doc_id, "title": h.title, "snippet": h.text[:200]} for h in hits]}
        cache[cache_key] = out
        return out

    return app


app = create_app()
