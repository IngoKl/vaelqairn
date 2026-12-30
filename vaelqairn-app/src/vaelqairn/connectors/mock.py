"""In-process mock connector — no network. For demos, smoke tests and trying modules out."""

from __future__ import annotations

import asyncio
import hashlib
import random
from typing import Any, Literal, override

from pydantic import BaseModel, Field

from vaelqairn.connectors.base import Connector, ConnectorError, Reply, SendContext, Usage
from vaelqairn.util import estimate_tokens

#: Per-chunk waits are collected until they reach this, so one asyncio sleep covers several chunks.
_MIN_SLEEP_S = 0.02


async def _sleep(seconds: float) -> None:
    """``asyncio.sleep`` that does not sleep at all for 0 (a zero-latency mock in tests)."""
    if seconds > 0:
        await asyncio.sleep(seconds)


SENTENCES = [
    "That is an interesting question.",
    "Here is what I can tell you about it.",
    "There are a few things worth considering.",
    "In short, it depends on the context.",
    "Let me break this down step by step.",
    "Many people ask about this.",
    "The answer is not entirely straightforward.",
    "I hope this helps clarify things.",
    "Feel free to ask a follow-up question.",
    "This is a simplified explanation.",
]


def mock_reply(message: str, turn: int, mode: str, rng: random.Random) -> str:
    """The mock's reply: the message echoed, or three stock sentences (the same ones for the same message
    in ``deterministic`` mode)."""
    if mode == "echo":
        return message
    head = message.strip().replace("\n", " ")
    if len(head) > 80:
        head = head[:77] + "..."
    k = 3
    if mode == "deterministic":
        seed = int(hashlib.sha256(message.encode()).hexdigest()[:8], 16)
        picks = random.Random(seed).sample(SENTENCES, k)
    else:
        picks = rng.sample(SENTENCES, k)
    prefix = f"(turn {turn + 1}) " if turn > 0 else ""
    return f'{prefix}You asked: "{head}". ' + " ".join(picks)


class MockConfig(BaseModel):
    mode: Literal["deterministic", "random", "echo"] = Field(
        "deterministic", description="deterministic: same input → same output"
    )
    latency_ms: float = Field(80.0, ge=0, description="Total simulated latency")
    jitter_ms: float = Field(20.0, ge=0)
    stream: bool = True
    chunk_count: int = Field(6, ge=1, le=200)
    failure_rate: float = Field(0.0, ge=0, le=1, description="Probability of a simulated 500 error")
    max_length: int = Field(0, ge=0, description="Reject messages longer than this (0 = unlimited)")
    seed: int | None = None


class MockConnector(Connector):
    type_id = "mock"
    display_name = "Mock (In-Process)"
    description = "Simulated AI system without network access. Useful for trying modules and for tests."
    Config = MockConfig
    supports_streaming = True
    #: The reply is made from ``ctx.messages`` (the turn count, the token usage).
    sends_history = True
    keeps_conversation = False
    config: MockConfig

    def __init__(self, config: BaseModel | dict[str, Any]) -> None:
        super().__init__(config)
        self._rng = random.Random(self.config.seed)

    @override
    async def send(self, ctx: SendContext) -> Reply:
        c = self.config
        msg = ctx.message
        if c.max_length and len(msg) > c.max_length:
            raise ConnectorError(
                f"Message too long ({len(msg)} > {c.max_length})",
                outcome="app_error",
                http_status=400,
                error_code="MESSAGE_TOO_LONG",
            )
        total = max(0.0, c.latency_ms + self._rng.uniform(-c.jitter_ms, c.jitter_ms)) / 1000
        if c.failure_rate and self._rng.random() < c.failure_rate:
            await _sleep(total / 2)
            raise ConnectorError("Simulated server error", outcome="http_error", http_status=500)
        text = mock_reply(msg, ctx.turn, c.mode, self._rng)
        if c.stream:
            first = total * 0.4
            per = (total - first) / c.chunk_count
            await _sleep(first)
            size = max(1, len(text) // c.chunk_count + 1)
            owed = 0.0
            for i in range(0, len(text), size):
                ctx.on_chunk(text[i : i + size])
                # Short per-chunk waits are collected: each asyncio sleep lasts at least the timer
                # resolution (about 15.6 ms on Windows), so many tiny ones would stretch the latency.
                owed += per
                if owed >= _MIN_SLEEP_S:
                    await _sleep(owed)
                    owed = 0.0
            await _sleep(owed)
        else:
            await _sleep(total)
        return Reply(
            text=text,
            raw={"mode": c.mode},
            http_status=200,
            usage=Usage(
                prompt_tokens=sum(estimate_tokens(m.content) for m in ctx.messages),
                completion_tokens=estimate_tokens(text),
            ),
            metadata={"mock_mode": c.mode},
        )

    @override
    async def health_check(self, ctx: SendContext) -> dict[str, Any] | None:
        return {"status": "ok", "mode": self.config.mode}

    @override
    async def system_info(self, ctx: SendContext) -> dict[str, Any]:
        return {"connector": "mock", **self.config.model_dump()}
