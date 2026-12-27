"""Embeddings through an OpenAI-compatible ``/embeddings`` endpoint (for semantic similarity)."""

from __future__ import annotations

import math
from typing import Any, Protocol

import httpx
from pydantic import ValidationError

from vaelqairn.connectors.http import HttpFactory, json_or_none
from vaelqairn.connectors.openai_chat import OpenAIChat
from vaelqairn.util import estimate_tokens

#: Texts per ``/embeddings`` request.
BATCH = 64


class EmbeddingError(RuntimeError):
    """The embeddings endpoint is misconfigured or returned an unusable response."""


class UsageCounter(Protocol):
    """Where request and token counts go (``engine.conversation.UsageLedger``)."""

    def add_counts(self, *, requests: int, tokens_in: int, tokens_out: int, estimated: bool) -> None: ...


async def embed_texts(
    config: dict[str, Any],
    model: str,
    texts: list[str],
    *,
    transport: httpx.AsyncBaseTransport | None = None,
    ledger: UsageCounter | None = None,
) -> list[list[float]]:
    """Vectors for ``texts`` from an OpenAI-compatible ``/embeddings`` endpoint. ``config`` is the
    (env-resolved) config of an OpenAI-compatible target: its base URL (an Azure ``?api-version=``
    included), API key and key header, extra and secret headers, proxy, TLS and timeout settings apply
    as they do to its chat requests. ``ledger`` (a ``UsageLedger``) counts each batch request and its
    input tokens (estimated when not reported)."""
    if not str(config.get("base_url") or "").strip():
        raise EmbeddingError("Embeddings endpoint has no base_url (use an OpenAI-compatible target)")
    if not model:
        raise EmbeddingError("No embedding model given")
    try:
        api = OpenAIChat(config)
    except ValidationError as e:
        # Without the offending input values: they may be secrets, and this message is logged.
        problems = "; ".join(
            f"{'.'.join(str(p) for p in err['loc']) or 'config'}: {err['msg']}"
            for err in e.errors(include_input=False, include_url=False)
        )
        raise EmbeddingError(f"Embeddings endpoint config is not OpenAI-compatible: {problems}") from None
    url, headers = api.endpoint("/embeddings"), api.request_headers()
    factory = HttpFactory(
        verify=api.verify_tls, timeout=api.timeout_s, transport=transport, proxy=api.proxy_url
    )
    out: list[list[float]] = []
    try:
        client = factory.new_client()
        for i in range(0, len(texts), BATCH):
            batch = [t or " " for t in texts[i : i + BATCH]]
            resp = await client.post(url, json={"model": model, "input": batch}, headers=headers)
            data = json_or_none(resp)
            if resp.status_code >= 400 or not isinstance(data, dict):
                raise EmbeddingError(
                    f"Embedding request failed: HTTP {resp.status_code} {str(data or resp.text)[:300]}"
                )
            raw_items = data.get("data") or []
            if not isinstance(raw_items, list) or not all(isinstance(d, dict) for d in raw_items):
                raise EmbeddingError("Embedding response has no 'data' list")
            if ledger is not None:
                usage = data.get("usage")
                reported = usage.get("prompt_tokens") if isinstance(usage, dict) else None
                if not isinstance(reported, int):
                    reported = None
                ledger.add_counts(
                    requests=1,
                    tokens_in=reported if reported is not None else sum(estimate_tokens(t) for t in batch),
                    tokens_out=0,
                    estimated=reported is None,
                )
            items = sorted(
                raw_items, key=lambda d: d.get("index", 0) if isinstance(d.get("index"), int) else 0
            )
            if len(items) != len(batch):
                raise EmbeddingError(
                    f"Embedding response size mismatch: {len(items)} vectors for {len(batch)} texts"
                )
            out.extend(_vector(item.get("embedding")) for item in items)
    finally:
        await factory.aclose()
    if out and len({len(v) for v in out}) > 1:
        raise EmbeddingError("Embedding vectors have different dimensions")
    return out


def _vector(raw: Any) -> list[float]:
    """A finite float vector, or :class:`EmbeddingError` (a NaN would poison the similarity summary)."""
    if not isinstance(raw, list) or not raw:
        raise EmbeddingError(
            "Embedding response item has no 'embedding' list (base64 encoding is not supported)"
        )
    try:
        vec = [float(x) for x in raw]
    except (TypeError, ValueError) as e:
        raise EmbeddingError(f"Embedding contains a non-numeric value: {e}") from e
    if not all(math.isfinite(x) for x in vec):
        raise EmbeddingError("Embedding contains NaN or infinite values")
    return vec
