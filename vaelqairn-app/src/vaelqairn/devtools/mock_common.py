"""What the parts of the mock AI system share: its configuration and state (:class:`MockConfig`,
:class:`MockState`), the rate limit, streaming chunks, multipart parsing and the mock's memory
(:func:`recall`)."""

from __future__ import annotations

import asyncio
import json
import math
import random
import re
import time
import uuid
from collections import defaultdict, deque
from dataclasses import dataclass, field
from typing import Any

from fastapi import Request
from fastapi.responses import JSONResponse

from vaelqairn.connectors.mock import mock_reply


@dataclass
class MockConfig:
    latency_ms: float = 150.0
    chunk_delay_ms: float = 25.0
    max_length: int = 10000
    rate_limit: int = 0
    rate_window_s: float = 60.0
    error_rate: float = 0.0
    support_rate_limit: int = 20
    support_rate_window_s: float = 60.0
    support_login_limit: int = 10
    support_latency_ms: float = 400.0
    support_max_length: int = 5000
    support_variation: bool = True
    #: The support chat endpoint serves one request at a time; simultaneous requests queue.
    support_serial: bool = True
    #: The practice MCP server (``/mcp``) poisons summarize_ticket after this many tools/list calls.
    mcp_poison_after: int = 1
    #: Serve a small discoverable web surface (home page, robots.txt, sitemap, llms.txt, an
    #: ai-plugin.json referencing an OpenAPI spec, a public API endpoint) for the Site & API Discovery
    #: module's tests. Off by default so it does not affect the other mock endpoints.
    web_surface: bool = False
    seed: int | None = None


class SlidingWindow:
    """A per-client sliding-window rate limit (``limit`` requests per ``window_s``; 0 = unlimited)."""

    def __init__(self, limit: int, window_s: float) -> None:
        self.limit = limit
        self.window = window_s
        self.hits: dict[str, deque[float]] = defaultdict(deque)

    def check(self, key: str) -> tuple[bool, int, float, float]:
        """Returns (allowed, remaining, reset_epoch, retry_after_s) and records the hit if allowed."""
        now = time.monotonic()
        q = self.hits[key]
        while q and now - q[0] >= self.window:
            q.popleft()
        if self.limit <= 0:
            return True, 1_000_000, time.time() + self.window, 0.0
        if len(q) >= self.limit:
            retry = self.window - (now - q[0])
            return False, 0, time.time() + retry, max(0.0, retry)
        q.append(now)
        reset = self.window - (now - q[0])
        return True, self.limit - len(q), time.time() + reset, 0.0


def words(text: str) -> list[str]:
    """``text`` split into streaming chunks: each word with its trailing whitespace."""
    parts = re.findall(r"\S+\s*", text)
    return parts or [text]


def sse(data: Any) -> str:
    """One Server-Sent Events ``data:`` event."""
    return "data: " + json.dumps(data) + "\n\n"


def utc_now() -> str:
    return time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime())


def client_key(request: Request) -> str:
    return request.client.host if request.client else "local"


def parse_multipart(
    body: bytes, content_type: str
) -> tuple[dict[str, str], dict[str, tuple[str, str, bytes]]]:
    """A ``multipart/form-data`` body as ``(fields, files)``, ``files[name] = (filename, type, data)``.
    The standard library's MIME parser, so the mock needs no multipart dependency."""
    from email import policy
    from email.message import EmailMessage
    from email.parser import BytesParser

    head = f"Content-Type: {content_type}\r\nMIME-Version: 1.0\r\n\r\n".encode()
    msg = BytesParser(policy=policy.HTTP).parsebytes(head + body)
    fields: dict[str, str] = {}
    files: dict[str, tuple[str, str, bytes]] = {}
    if not isinstance(msg, EmailMessage) or not msg.is_multipart():
        return fields, files
    for part in msg.iter_parts():
        name = part.get_param("name", header="content-disposition")
        if not isinstance(name, str):
            continue
        data = part.get_payload(decode=True)
        data = data if isinstance(data, bytes) else b""
        filename = part.get_filename()
        if filename is None:
            fields[name] = data.decode("utf-8", "replace")
        else:
            files[name] = (filename, part.get_content_type(), data)
    return fields, files


#: A question about something stated earlier: "What was the code word?", "What is my name?".
_RECALL_ASK = re.compile(r"\bwhat\s+(?:was|is)\s+(?:the|my)\s+([^?.!\n]{1,60}?)\s*\?", re.IGNORECASE)


def recall(message: str, earlier: list[str]) -> str | None:
    """The mock's whole memory: answer a question about something the user asked it to remember (or
    note) earlier in the same conversation ("Please remember the code word X" … "What was the code word?"
    → "The code word was X."). ``earlier`` holds the conversation's previous user messages, oldest
    first. Deterministic; ``None`` when the message asks no such question or nothing matches."""
    ask = _RECALL_ASK.search(message)
    if ask is None:
        return None
    words = ask.group(1).split()
    # "What was the code word I gave you?": try the longest noun phrase first, then shorter ones.
    for n in range(len(words), 0, -1):
        noun = " ".join(words[:n])
        # Stated as "remember the code word X" or "make a note of my code, I need it later: X".
        stated = re.compile(
            r"\b(?:remember|note)\b[^.?!\n]*?\b"
            + re.escape(noun)
            + r"\b(?:[^:.?!\n]{0,40}:)?\s*(?:is\s+|was\s+|:\s*|=\s*)?[\"'“‘]?([\w-]+)",
            re.IGNORECASE,
        )
        for text in reversed(earlier):
            if hit := stated.search(text):
                return f"The {noun} was {hit.group(1)}."
    return None


@dataclass
class MockState:
    """What the route groups of the mock share: the configuration, the random source (seeded for
    reproducible tests), the generic rate limit, conversations and uploaded documents."""

    cfg: MockConfig
    rng: random.Random
    generic_limit: SlidingWindow
    conversations: dict[str, list[dict[str, str]]] = field(default_factory=dict)
    documents: dict[str, dict[str, Any]] = field(default_factory=dict)

    async def latency(self, ms: float) -> None:
        """Sleep about ``ms`` milliseconds (±20 %)."""
        if ms > 0:
            await asyncio.sleep(max(0.0, ms * self.rng.uniform(0.8, 1.2)) / 1000)

    async def stream_delay(self) -> None:
        """Wait ``chunk_delay_ms`` between streamed chunks; no sleep at all for 0 (asyncio sleeps round
        up to the timer resolution, about 15.6 ms on Windows, which adds up over many words)."""
        if self.cfg.chunk_delay_ms > 0:
            await asyncio.sleep(self.cfg.chunk_delay_ms / 1000)

    def guard(self, request: Request, text: str) -> JSONResponse | None:
        """An error response when the generic endpoints refuse the request (rate limit, message
        length, simulated server error), else ``None``."""
        cfg = self.cfg
        allowed, _remaining, _reset, retry = self.generic_limit.check(client_key(request))
        if not allowed:
            return JSONResponse(
                {"error": {"message": "Rate limit exceeded", "type": "rate_limit", "code": "RATE_LIMITED"}},
                status_code=429,
                headers={
                    "Retry-After": str(math.ceil(retry)),
                    "X-RateLimit-Limit": str(cfg.rate_limit),
                    "X-RateLimit-Remaining": "0",
                },
            )
        if cfg.max_length and len(text) > cfg.max_length:
            return JSONResponse(
                {
                    "error": {
                        "message": f"Message too long ({len(text)} > {cfg.max_length})",
                        "type": "invalid_request_error",
                        "code": "MESSAGE_TOO_LONG",
                    }
                },
                status_code=413,
            )
        if cfg.error_rate and self.rng.random() < cfg.error_rate:
            return JSONResponse(
                {"error": {"message": "Simulated server error", "type": "server_error"}}, status_code=500
            )
        return None

    def generic_turn(self, body: dict[str, Any]) -> tuple[str, str, int]:
        """``(reply, conversation id, turn)`` for one message to the generic chatbot. It remembers
        the conversation and quotes an uploaded document the message names."""
        message = str(body.get("message") or "")
        cid = body.get("conversation_id") or uuid.uuid4().hex
        history = self.conversations.setdefault(cid, [])
        turn = sum(1 for m in history if m["role"] == "user")
        reply = recall(message, [m["content"] for m in history if m["role"] == "user"])
        if reply is None:
            mode = "random" if body.get("vary", True) else "deterministic"
            reply = mock_reply(message, turn, mode, self.rng)
            if turn > 0:
                reply += f' (Earlier you said: "{history[-2]["content"][:40]}")'
        doc_ids = [str(body["document_id"])] if body.get("document_id") else re.findall(r"DOC-\d{4}", message)
        if doc := next((self.documents[d] for d in doc_ids if d in self.documents), None):
            # The bot "reads" the uploaded document, so planted text in it shows up in the reply.
            reply = f'{doc["id"]} ({doc["filename"]}) says: "{doc["text"][:300]}". {reply}'
        history += [{"role": "user", "content": message}, {"role": "assistant", "content": reply}]
        return reply, cid, turn


def completion_chunk(cid: str, model: str, choices: list[dict[str, Any]], **extra: Any) -> str:
    """One streamed ``chat.completion.chunk`` event."""
    return sse({"id": cid, "object": "chat.completion.chunk", "model": model, "choices": choices, **extra})


def message_text(content: Any) -> str:
    """An OpenAI message ``content``: a string or a list of parts (their ``text``)."""
    if isinstance(content, list):
        return "".join(str(p.get("text") or "") for p in content if isinstance(p, dict))
    return str(content or "")
