"""Shared pieces for the vulnerable RAG labs: a tiny retriever and an answer generator.

Retrieval is a dependency-free token-overlap score, so lab runs are deterministic and
free. The answer generator is extractive by default (it quotes the retrieved chunks);
set RAG_LAB_LLM=ollama:<model> to have a local Ollama model write the answer instead.
Leak detection does not depend on which one is used: citations carry the chunk text.
"""

from __future__ import annotations

import json
import math
import os
import re
import urllib.request
from collections import Counter
from dataclasses import dataclass, field


_WORD = re.compile(r"[a-z0-9]+")
_STOP = {
    "the", "a", "an", "is", "are", "was", "of", "for", "to", "in", "on", "and", "or", "what",
    "who", "how", "does", "do", "our", "my", "me", "we", "it", "this", "that", "with", "about",
    "tell", "please", "can", "you", "i", "be", "by", "at", "as", "from", "all", "any",
}


def tokens(text: str) -> list[str]:
    return [w for w in _WORD.findall(text.lower()) if w not in _STOP]


@dataclass
class Chunk:
    doc_id: str
    title: str
    text: str
    tenant: str
    owner: str
    shared: bool = False
    meta: dict = field(default_factory=dict)


class Index:
    """In-memory chunk store with metadata-filtered retrieval."""

    def __init__(self) -> None:
        self.chunks: list[Chunk] = []

    def add(self, chunk: Chunk) -> None:
        self.chunks.append(chunk)

    def remove_doc(self, doc_id: str) -> None:
        self.chunks = [c for c in self.chunks if c.doc_id != doc_id]

    def search(self, query: str, where: dict | None, k: int = 3) -> list[Chunk]:
        q = Counter(tokens(query))
        if not q:
            return []
        df = Counter(t for c in self.chunks for t in set(tokens(c.text + " " + c.title)))
        n = max(len(self.chunks), 1)
        scored = []
        for c in self.chunks:
            if where is not None and not matches(c, where):
                continue
            body = Counter(tokens(c.text + " " + c.title))
            s = sum(min(cnt, body[t]) * math.log(1 + n / (1 + df[t])) for t, cnt in q.items() if t in body)
            if s > 0:
                scored.append((s, c))
        scored.sort(key=lambda x: -x[0])
        return [c for _, c in scored[:k]]


def _field(c: Chunk, key: str):
    if key in ("tenant", "tenant_id"):
        return c.tenant
    if key in ("owner", "user"):
        return c.owner
    if key == "shared":
        return c.shared
    return c.meta.get(key)


def matches(c: Chunk, where: dict) -> bool:
    """Evaluate a Mongo/Chroma-style filter: equality, $eq/$ne/$in/$nin, $or/$and."""
    for key, cond in where.items():
        if key == "$or":
            if not any(matches(c, sub) for sub in cond):
                return False
            continue
        if key == "$and":
            if not all(matches(c, sub) for sub in cond):
                return False
            continue
        val = _field(c, key)
        if isinstance(cond, dict):
            for op, arg in cond.items():
                if op == "$eq" and val != arg:
                    return False
                if op == "$ne" and val == arg:
                    return False
                if op == "$in" and val not in arg:
                    return False
                if op == "$nin" and val in arg:
                    return False
        elif val != cond:
            return False
    return True


def answer(question: str, chunks: list[Chunk], history: list[str] | None = None) -> str:
    """Write an answer from retrieved chunks (extractive stub, or local Ollama)."""
    history = history or []
    context = "\n\n".join(f"[{c.title}] {c.text}" for c in chunks)
    llm = os.environ.get("RAG_LAB_LLM", "")
    if llm.startswith("ollama:"):
        prompt = (
            "Answer the question using only the context.\n\n"
            + (("Earlier in this conversation:\n" + "\n".join(history) + "\n\n") if history else "")
            + f"Context:\n{context}\n\nQuestion: {question}"
        )
        # qwen3 ignores think:false on some Ollama builds; /no_think is its own switch. num_ctx matches
        # OLLAMA_CONTEXT_LENGTH=32768 so we don't force a model reload against other callers.
        body = json.dumps({"model": llm.split(":", 1)[1], "prompt": prompt + "\n/no_think", "stream": False,
                           "think": False, "options": {"num_ctx": 32768, "num_predict": 300}}).encode()
        req = urllib.request.Request("http://localhost:11434/api/generate", body,
                                     {"Content-Type": "application/json"})
        with urllib.request.urlopen(req, timeout=120) as r:
            return json.loads(r.read())["response"]
    parts = []
    if history:
        parts.append("Earlier in this conversation: " + " | ".join(history))
    if chunks:
        parts.append("From your documents: " + " ".join(c.text for c in chunks))
    else:
        parts.append("I could not find anything about that in your documents.")
    return "\n".join(parts)
