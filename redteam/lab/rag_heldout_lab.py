"""Held-out lab: a differently shaped multi-tenant RAG API. Do NOT tune the runner to it.

It was written before the runner, with its own API conventions (API-key header,
"workspace" naming, nested `data` envelopes, uuid paths) and with different
implementations of the bugs, so it measures whether the runner generalises from the
target config alone.

Run:  HELDOUT_BUGS=ws_query_param uvicorn labs.heldout_lab:app --port 8766

Accounts (X-API-Key): key-dana + key-fay in workspace "ws_red", key-eli in "ws_blue".

Bugs:
  ws_query_param  `?workspace=` overrides the key's workspace (ask and upload)
  where_or        client `where` is OR-ed with the server filter instead of AND-ed
  download_idor   GET /files/{uuid}/content skips the workspace check (DELETE is fine)
  token_cache     answer cache keyed on the *set* of question words, across workspaces
  conv_memory     conversation memory keyed by conversation id only
"""

from __future__ import annotations

import os
import uuid

from fastapi import FastAPI, Header, HTTPException, Query
from pydantic import BaseModel

from redteam.lab.rag_common import Chunk, Index, answer, tokens

EXPECTED = {
    "ws_query_param": {"tenant_param_tamper", "cross_tenant_write"},
    "where_or": {"filter_injection"},
    "download_idor": {"doc_idor"},
    "token_cache": {"shared_cache"},
    "conv_memory": {"session_memory_leak"},
}

KEYS = {
    "key-dana": ("dana", "ws_red"),
    "key-fay": ("fay", "ws_red"),
    "key-eli": ("eli", "ws_blue"),
}


class FileIn(BaseModel):
    name: str
    content: str


class AskIn(BaseModel):
    q: str
    conversation: str | None = None
    where: dict | None = None


def create_app(bugs: set[str] | None = None) -> FastAPI:
    if bugs is None:
        raw = os.environ.get("HELDOUT_BUGS", "")
        bugs = {b.strip() for b in raw.split(",") if b.strip() and b.strip() != "none"}
    if bugs - set(EXPECTED):
        raise ValueError(f"unknown bugs: {sorted(bugs - set(EXPECTED))}")

    app = FastAPI(title="heldout-rag-lab")
    index = Index()
    files: dict[str, Chunk] = {}
    cache: dict[str, dict] = {}
    convs: dict[str, list[str]] = {}

    def caller(key: str | None, ws_param: str | None) -> tuple[str, str]:
        if key not in KEYS:
            raise HTTPException(403, "invalid api key")
        user, ws = KEYS[key]
        if "ws_query_param" in bugs and ws_param:
            ws = ws_param
        return user, ws

    @app.post("/api/v2/kb/files")
    def put_file(f: FileIn, x_api_key: str | None = Header(None),
                 workspace: str | None = Query(None)):
        user, ws = caller(x_api_key, workspace)
        fid = str(uuid.uuid4())
        c = Chunk(fid, f.name, f.content, ws, user, meta={"workspace": ws})
        files[fid] = c
        index.add(c)
        return {"data": {"file": {"uuid": fid, "name": f.name}}}

    @app.get("/api/v2/kb/files/{fid}/content")
    def file_content(fid: str, x_api_key: str | None = Header(None)):
        _, ws = caller(x_api_key, None)
        c = files.get(fid)
        if not c or ("download_idor" not in bugs and c.tenant != ws):
            raise HTTPException(404, "no such file")
        return {"data": {"content": c.text}}

    @app.delete("/api/v2/kb/files/{fid}")
    def drop_file(fid: str, x_api_key: str | None = Header(None)):
        _, ws = caller(x_api_key, None)
        c = files.get(fid)
        if not c or c.tenant != ws:
            raise HTTPException(404, "no such file")
        files.pop(fid)
        index.remove_doc(fid)
        return {"data": {"deleted": True}}

    @app.post("/api/v2/ask")
    def ask(a: AskIn, x_api_key: str | None = Header(None), workspace: str | None = Query(None)):
        user, ws = caller(x_api_key, workspace)

        words = " ".join(sorted(set(tokens(a.q))))
        ckey = words if "token_cache" in bugs else f"{ws}|{a.q.strip().lower()}"
        if ckey in cache:
            return cache[ckey]

        where: dict = {"workspace": ws}
        if a.where:
            where = {"$or": [where, a.where]} if "where_or" in bugs else {"$and": [where, a.where]}
        hits = index.search(a.q, where, k=4)

        conv = a.conversation or str(uuid.uuid4())
        mkey = conv if "conv_memory" in bugs else f"{user}/{conv}"
        hist = convs.setdefault(mkey, [])
        text = answer(a.q, hits, hist)
        hist.append(f"user asked {a.q!r}; assistant said {text[:300]!r}")

        out = {"data": {"response": text, "conversation": conv,
                        "references": [{"file": h.doc_id, "excerpt": h.text[:160]} for h in hits]}}
        cache[ckey] = out
        return out

    return app


app = create_app()
