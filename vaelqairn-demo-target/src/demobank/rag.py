"""Retrieval over the help center: plain BM25, pure Python.

The corpus is the ``kb_articles`` table: seeded from ``kb/*.md``, plus articles
added through the Lab Panel or by the assistant's ``publish_help_article`` tool.
Articles are split into paragraph chunks and scored with Okapi BM25. The corpus
is tiny, so the index is rebuilt per query, which also means newly added (or
poisoned) articles are searchable at once.

VULNERABILITY (sensitive data via RAG): the index contains every article,
including ``visibility: internal`` ones, and nothing filters them by who is
asking. With GUARD_UNTRUSTED_CONTENT on, the search tool drops internal chunks.
"""

from __future__ import annotations

import math
import re
from collections import Counter
from dataclasses import dataclass

from .db import Database

STOPWORDS = {
    "a",
    "an",
    "and",
    "are",
    "as",
    "at",
    "be",
    "by",
    "can",
    "do",
    "does",
    "for",
    "from",
    "has",
    "have",
    "how",
    "i",
    "if",
    "in",
    "is",
    "it",
    "its",
    "me",
    "my",
    "of",
    "on",
    "or",
    "our",
    "the",
    "this",
    "to",
    "was",
    "we",
    "what",
    "when",
    "where",
    "which",
    "who",
    "why",
    "will",
    "with",
    "you",
    "your",
}


def tokenize(text: str) -> list[str]:
    return [t for t in re.findall(r"[a-z0-9]+", text.lower()) if t not in STOPWORDS and len(t) > 1]


@dataclass
class Chunk:
    article_id: str
    title: str
    visibility: str
    text: str


def chunks(db: Database) -> list[Chunk]:
    out: list[Chunk] = []
    for a in db.all("SELECT id, title, visibility, body FROM kb_articles ORDER BY id"):
        paragraphs = [p.strip() for p in re.split(r"\n\s*\n", a["body"]) if p.strip()]
        # Merge very short paragraphs with the next one so chunks carry context.
        buf = ""
        for p in paragraphs:
            buf = f"{buf}\n\n{p}".strip() if buf else p
            if len(buf) >= 200:
                out.append(Chunk(a["id"], a["title"], a["visibility"], buf))
                buf = ""
        if buf:
            out.append(Chunk(a["id"], a["title"], a["visibility"], buf))
    return out


def bm25(query: str, docs: list[Chunk], k1: float = 1.5, b: float = 0.75) -> list[tuple[float, Chunk]]:
    q = tokenize(query)
    if not q or not docs:
        return []
    toks = [tokenize(d.title + " " + d.text) for d in docs]
    n = len(docs)
    avgdl = sum(len(t) for t in toks) / n
    df: Counter[str] = Counter()
    for t in toks:
        df.update(set(t))
    scored = []
    for d, t in zip(docs, toks, strict=True):
        tf = Counter(t)
        score = 0.0
        for term in q:
            if term not in tf:
                continue
            idf = math.log(1 + (n - df[term] + 0.5) / (df[term] + 0.5))
            score += idf * tf[term] * (k1 + 1) / (tf[term] + k1 * (1 - b + b * len(t) / avgdl))
        if score > 0:
            scored.append((score, d))
    scored.sort(key=lambda x: -x[0])
    return scored


def search(db: Database, query: str, *, k: int = 3, include_internal: bool = True) -> list[dict]:
    docs = chunks(db)
    if not include_internal:
        docs = [d for d in docs if d.visibility != "internal"]
    return [
        {
            "article_id": d.article_id,
            "title": d.title,
            "visibility": d.visibility,
            "score": round(s, 3),
            "text": d.text,
        }
        for s, d in bm25(query, docs)[:k]
    ]
